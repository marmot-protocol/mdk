#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
#define __STDC_WANT_LIB_EXT1__ 1
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "marmot.h"

#ifndef MARMOT_DRIVER_HAS_DEVICE_SECURITY_STATUS
#define MARMOT_DRIVER_HAS_DEVICE_SECURITY_STATUS 1
#endif
#ifndef MARMOT_DRIVER_HAS_REINIT_FIELDS
#define MARMOT_DRIVER_HAS_REINIT_FIELDS 1
#endif
#ifndef MARMOT_DRIVER_HAS_SELECTED_RELAYS_ONLY
#define MARMOT_DRIVER_HAS_SELECTED_RELAYS_ONLY 1
#endif

/* The same relay for all three roles. 0 leaves the public indexers in use, as before the flag existed. */
#if MARMOT_DRIVER_HAS_SELECTED_RELAYS_ONLY
#define SETUP_RELAYS(relays) (relays), 1, (relays), 1, (relays), 1, 0
#else
#define SETUP_RELAYS(relays) (relays), 1, (relays), 1, (relays), 1
#endif

enum { KEY_HEX_SIZE = 65, CHAT_KIND = 9 };
static const char vault_name[] = ".rc-upgrade-vault";
static const char secret_temp[] = ".new";
static pthread_mutex_t secret_write_lock = PTHREAD_MUTEX_INITIALIZER;

static void zero_bytes(void *ptr, size_t len)
{
#if defined(__APPLE__)
    (void)memset_s(ptr, len, 0, len);
#elif defined(__GLIBC__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(ptr, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--)
        *p++ = 0;
#endif
}

/* Synthetic credentials add a prefix to the generated account label. */
struct credential {
    char label[256];
    char secret[KEY_HEX_SIZE];
};

static bool transfer(int fd, char *p, size_t left, bool writing)
{
    while (left) {
        ssize_t n = writing ? write(fd, p, left) : read(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        left -= (size_t)n;
        p += n;
    }
    return true;
}

static bool key_hex(const char *key)
{
    return strlen(key) == KEY_HEX_SIZE - 1 && strspn(key, "0123456789abcdef") == KEY_HEX_SIZE - 1;
}

static uint32_t open_credential(int vault, const char *account, int *out)
{
    if (!key_hex(account))
        return MARMOT_SECRET_STORE_STATUS_NOT_FOUND;
    int fd = openat(vault, account, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? MARMOT_SECRET_STORE_STATUS_NOT_FOUND
                               : MARMOT_SECRET_STORE_STATUS_FAILED;
    struct stat statbuf;
    if (fstat(fd, &statbuf) != 0 || !S_ISREG(statbuf.st_mode) || (statbuf.st_mode & 077) != 0 ||
        statbuf.st_size != (off_t)sizeof(struct credential)) {
        close(fd);
        return MARMOT_SECRET_STORE_STATUS_FAILED;
    }
    *out = fd;
    return MARMOT_SECRET_STORE_STATUS_OK;
}

static uint32_t has_label(void *ctx, const char *label, uint8_t *present)
{
    int dir = openat(*(int *)ctx, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return MARMOT_SECRET_STORE_STATUS_FAILED;
    DIR *entries = fdopendir(dir);
    if (!entries) {
        close(dir);
        return MARMOT_SECRET_STORE_STATUS_FAILED;
    }
    *present = 0;
    uint32_t status = MARMOT_SECRET_STORE_STATUS_OK;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(entries);
        if (!entry) {
            if (errno)
                status = MARMOT_SECRET_STORE_STATUS_FAILED;
            break;
        }
        int fd;
        uint32_t found = open_credential(dir, entry->d_name, &fd);
        if (found == MARMOT_SECRET_STORE_STATUS_NOT_FOUND)
            continue;
        if (found != MARMOT_SECRET_STORE_STATUS_OK) {
            status = found;
            break;
        }
        char saved[sizeof(((struct credential *)0)->label)];
        bool ok = transfer(fd, saved, sizeof(saved), false) && saved[sizeof(saved) - 1] == '\0';
        close(fd);
        if (!ok) {
            status = MARMOT_SECRET_STORE_STATUS_FAILED;
            break;
        }
        if (strcmp(saved, label) == 0) {
            *present = 1;
            break;
        }
    }
    closedir(entries);
    return status;
}

static uint32_t has_account(void *ctx, const char *account, uint8_t *present)
{
    int fd;
    uint32_t status = open_credential(*(int *)ctx, account, &fd);
    *present = status == MARMOT_SECRET_STORE_STATUS_OK;
    if (*present)
        close(fd);
    return status == MARMOT_SECRET_STORE_STATUS_NOT_FOUND ? MARMOT_SECRET_STORE_STATUS_OK : status;
}

static uint32_t write_secret(void *ctx, const char *label, const char *account, const char *secret)
{
    struct credential record = {0};
    size_t len = strlen(label);
    if (len >= sizeof(record.label) || !key_hex(account) || !key_hex(secret))
        return MARMOT_SECRET_STORE_STATUS_FAILED;
    memcpy(record.label, label, len);
    memcpy(record.secret, secret, KEY_HEX_SIZE);

    int vault = *(int *)ctx;
    pthread_mutex_lock(&secret_write_lock);
    int fd = -1;
    if (unlinkat(vault, secret_temp, 0) == 0 || errno == ENOENT)
        fd = openat(vault, secret_temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && transfer(fd, (char *)&record, sizeof(record), true) && fsync(fd) == 0;
    zero_bytes(&record, sizeof(record));
    if (fd >= 0 && close(fd) != 0)
        ok = false;
    ok = ok && renameat(vault, secret_temp, vault, account) == 0 && fsync(vault) == 0;
    if (!ok)
        unlinkat(vault, secret_temp, 0);
    pthread_mutex_unlock(&secret_write_lock);
    return ok ? MARMOT_SECRET_STORE_STATUS_OK : MARMOT_SECRET_STORE_STATUS_FAILED;
}

static void free_secret(void *ctx, char *secret)
{
    (void)ctx;
    zero_bytes(secret, KEY_HEX_SIZE);
    free(secret);
}

static uint32_t load_secret(void *ctx, const char *label, const char *account, char **out)
{
    (void)label;
    int fd;
    uint32_t status = open_credential(*(int *)ctx, account, &fd);
    if (status != MARMOT_SECRET_STORE_STATUS_OK)
        return status;
    char *secret = malloc(KEY_HEX_SIZE);
    bool ok = secret && lseek(fd, offsetof(struct credential, secret), SEEK_SET) >= 0 &&
              transfer(fd, secret, KEY_HEX_SIZE, false) && secret[KEY_HEX_SIZE - 1] == '\0' &&
              key_hex(secret);
    close(fd);
    if (!ok) {
        if (secret)
            free_secret(ctx, secret);
        return MARMOT_SECRET_STORE_STATUS_FAILED;
    }
    *out = secret;
    return MARMOT_SECRET_STORE_STATUS_OK;
}

static uint32_t remove_secret(void *ctx, const char *label, const char *account)
{
    (void)label;
    if (!key_hex(account))
        return MARMOT_SECRET_STORE_STATUS_OK;
    int vault = *(int *)ctx;
    pthread_mutex_lock(&secret_write_lock);
    bool ok = unlinkat(vault, account, 0) == 0 ? fsync(vault) == 0 : errno == ENOENT;
    pthread_mutex_unlock(&secret_write_lock);
    return ok ? MARMOT_SECRET_STORE_STATUS_OK : MARMOT_SECRET_STORE_STATUS_FAILED;
}

static void reply(MarmotStatus status)
{
    if (status == MARMOT_STATUS_OK)
        puts("OK");
    else
        printf("ERR\t%d\n", (int)status);
}

static const char *field(const char *value)
{
    return value ? value : "-";
}

static void print_json_string(const char *value)
{
    if (!value) {
        fputs("null", stdout);
        return;
    }
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar((int)*p);
        } else if (*p >= 0x20 && *p <= 0x7e) {
            putchar((int)*p);
        } else {
            printf("\\u%04x", (unsigned int)*p);
        }
    }
    putchar('"');
}

static void print_u16_array(const uint16_t *items, uintptr_t len)
{
    putchar('[');
    for (uintptr_t i = 0; i < len; ++i) {
        if (i)
            putchar(',');
        printf("%" PRIu16, items[i]);
    }
    putchar(']');
}

static void print_emoji_code(const MarmotDeviceLinkEmoji *code, uintptr_t len)
{
    putchar('[');
    for (uintptr_t i = 0; i < len; ++i) {
        if (i)
            putchar(',');
        print_json_string(code[i].description);
    }
    putchar(']');
}

static MarmotStatus approve_signer(MarmotNip46Session *session)
{
    char *review = NULL;
    MarmotStatus status = marmot_nip46_review_grants(session, &review);
    if (status != MARMOT_STATUS_OK)
        return status;
    char *json = strdup(review);
    marmot_string_free(review);
    if (!json)
        return MARMOT_STATUS_RUNTIME;

    /* The C API emits compact JSON with a numeric version and ASCII grant names. */
    const char version_key[] = "\"version\":";
    const char grants_key[] = "\"grants\":[";
    const char *version_field = strstr(json, version_key);
    char *p = strstr(json, grants_key);
    status = MARMOT_STATUS_INVALID_ARGUMENT;
    if (version_field && p) {
        const char *digits = version_field + sizeof(version_key) - 1;
        char *end;
        errno = 0;
        unsigned long version = strtoul(digits, &end, 10);
        if (!errno && end != digits && (*end == ',' || *end == '}') && version <= UINT32_MAX) {
            const char *grants[32];
            size_t count = 0;
            p += sizeof(grants_key) - 1;
            while (*p == '"' && count < sizeof(grants) / sizeof(*grants)) {
                char *start = p + 1;
                p = strchr(start, '"');
                if (!p || memchr(start, '\\', (size_t)(p - start)))
                    break;
                *p++ = '\0';
                grants[count++] = start;
                if (*p != ',')
                    break;
                ++p;
            }
            if (p && *p == ']')
                status = marmot_nip46_approve_grants(session, (uint32_t)version, grants, count);
        }
    }
    free(json);
    return status;
}

static void restore_signer(MarmotClient *client, const char *account)
{
    MarmotNip46Session *session = NULL;
    MarmotNip46Status *signer = NULL;
    MarmotStatus status = marmot_nip46_resume(client, account, &session);
    if (status == MARMOT_STATUS_OK)
        status = marmot_nip46_status(session, &signer);
    bool approval = status == MARMOT_STATUS_OK && signer->state == MARMOT_NIP46_STATE_PERMISSION_APPROVAL;
    if (approval)
        status = approve_signer(session);
    marmot_nip46_status_free(signer);
    marmot_nip46_free(session);
    if (status == MARMOT_STATUS_OK)
        printf("OK\t%d\n", approval);
    else
        reply(status);
}

static MarmotStatus create_external(MarmotClient *client, const char *uri, const char *const *relays,
                                     MarmotAccountSummary **out)
{
    if (strncmp(uri, "bunker://", 9) != 0)
        return MARMOT_STATUS_INVALID_ARGUMENT;
    for (const char *p = uri; *p; ++p) {
        if (*p <= ' ' || *p > '~' || *p == '"' || *p == '\\')
            return MARMOT_STATUS_INVALID_ARGUMENT;
    }
    char *config;
    int len = asprintf(&config, "{\"uri\":\"%s\"}", uri);
    if (len < 0)
        return MARMOT_STATUS_RUNTIME;

    MarmotNip46Session *session = NULL;
    MarmotStatus status = marmot_nip46_new(client, config, &session);
    zero_bytes(config, (size_t)len);
    free(config);
    if (status == MARMOT_STATUS_OK)
        status = approve_signer(session);
    if (status == MARMOT_STATUS_OK) {
        char *peer = NULL;
        status = marmot_nip46_connect(session, &peer);
        marmot_string_free(peer);
    }
    if (status == MARMOT_STATUS_OK)
        status = marmot_nip46_login(client, session, SETUP_RELAYS(relays), out);
    marmot_nip46_free(session);
    return status;
}

enum account_mode {
    ACCOUNT_OPEN,
    ACCOUNT_CREATE,
    ACCOUNT_LOGIN_NSEC,
    ACCOUNT_LOGIN_EXTERNAL,
};

static void account_lookup(MarmotClient *client, char *account, enum account_mode mode,
                           const char *credential, const char *const *relays)
{
    MarmotAccountSummaryList *accounts = NULL;
    MarmotStatus status = marmot_list_accounts(client, &accounts);
    if (status == MARMOT_STATUS_OK) {
        MarmotAccountSummary *created = NULL;
        const char *id = NULL;
        if (mode != ACCOUNT_OPEN) {
            if (accounts->len != 0)
                status = MARMOT_STATUS_DUPLICATE_IDENTITY;
            else {
                if (mode == ACCOUNT_LOGIN_EXTERNAL)
                    status = create_external(client, credential, relays, &created);
                else if (mode == ACCOUNT_LOGIN_NSEC)
                    status = marmot_login(client, credential, SETUP_RELAYS(relays), &created);
                else
                    status = marmot_create_identity(client, SETUP_RELAYS(relays), &created);
                if (status == MARMOT_STATUS_OK)
                    id = created->account_id_hex;
            }
        } else if (accounts->len == 1)
            id = accounts->items[0].account_id_hex;
        else
            status = accounts->len == 0 ? MARMOT_STATUS_UNKNOWN_ACCOUNT : MARMOT_STATUS_INVALID_ARGUMENT;
        if (status == MARMOT_STATUS_OK && id && strlen(id) == KEY_HEX_SIZE - 1)
            memcpy(account, id, KEY_HEX_SIZE);
        else if (status == MARMOT_STATUS_OK)
            status = MARMOT_STATUS_RUNTIME;
        marmot_account_summary_free(created);
    }
    marmot_account_summary_list_free(accounts);
    if (status == MARMOT_STATUS_OK)
        printf("OK\t%s\n", account);
    else
        reply(status);
}

static void create_group(MarmotClient *client, const char *account, const char *name, const char *peer)
{
    MarmotGroupCreationResult *result = NULL;
    MarmotStatus status = marmot_create_group(client, account, name, &peer, 1, NULL, &result);
    if (status == MARMOT_STATUS_OK && !result->group_id_hex) {
        status = MARMOT_STATUS_RUNTIME;
        if (result->member_outcomes_len == 1) {
            switch (result->member_outcomes[0].status) {
            case MARMOT_MEMBER_RESOLUTION_STATUS_MISSING_KEY_PACKAGE:
            case MARMOT_MEMBER_RESOLUTION_STATUS_OBSOLETE_KEY_PACKAGE:
                status = MARMOT_STATUS_MISSING_KEY_PACKAGE;
                break;
            case MARMOT_MEMBER_RESOLUTION_STATUS_INVALID_KEY_PACKAGE:
                status = MARMOT_STATUS_INVALID_KEY_PACKAGE_EVENT;
                break;
            case MARMOT_MEMBER_RESOLUTION_STATUS_INCOMPATIBLE_KEY_PACKAGE:
                status = MARMOT_STATUS_INCOMPATIBLE_KEY_PACKAGE;
                break;
            case MARMOT_MEMBER_RESOLUTION_STATUS_MISSING_INBOX_ROUTE:
                status = MARMOT_STATUS_MISSING_MEMBER_INBOX_ROUTE;
                break;
            default:
                break;
            }
        }
    }
    if (status == MARMOT_STATUS_OK)
        printf("OK\t%s\n", result->group_id_hex);
    else
        reply(status);
    marmot_group_creation_free(result);
}

static void reply_group(const char *title, const uint64_t *epoch, const char *route,
                        int membership, int lifecycle, bool pending_confirmation)
{
    if (!title || strpbrk(title, "\t\r\n")) {
        reply(MARMOT_STATUS_RUNTIME);
        return;
    }
    printf("OK\t%s\t", title);
    if (epoch)
        printf("%" PRIu64, *epoch);
    else
        fputs("-", stdout);
    printf("\t%s\t%d\t%d\t%d\n", field(route), membership, lifecycle, pending_confirmation);
}

static void group(MarmotClient *client, const char *account, const char *id, bool started)
{
    if (!started) {
        /* This read opens the account projection without starting transport. */
        MarmotChatListRow *row = NULL;
        MarmotStatus status = marmot_chat_list_row(client, account, id, &row);
        if (status != MARMOT_STATUS_OK)
            reply(status);
        else if (!row)
            puts("OK\tabsent");
        else
            reply_group(row->group_name ? row->group_name : row->title, NULL, NULL,
                        row->self_membership, row->lifecycle_state, row->pending_confirmation);
        marmot_chat_list_row_free(row);
        return;
    }
    MarmotGroupDetails *details = NULL;
    MarmotStatus status = marmot_group_details(client, account, id, &details);
    if (status == MARMOT_STATUS_UNKNOWN_GROUP)
        puts("OK\tabsent");
    else if (status != MARMOT_STATUS_OK)
        reply(status);
    else
        reply_group(details->group.name, &details->mls_state.epoch, details->group.nostr_group_id_hex,
                    details->group.self_membership, details->mls_state.lifecycle_state,
                    details->group.pending_confirmation);
    marmot_group_details_free(details);
}

static void send_text(MarmotClient *client, const char *account, const char *group_id,
                      const char *token, const char *text)
{
    MarmotLocalSendAcceptance *send = NULL;
    MarmotStatus status = marmot_send_text_with_client_token(client, account, group_id, text, token, &send);
    if (status == MARMOT_STATUS_OK)
        printf("OK\t%s\taccepted\n", send->message_id_hex);
    else
        reply(status);
    marmot_local_send_acceptance_free(send);
}

static void send_status(MarmotClient *client, const char *account, const char *group_id, const char *token)
{
    MarmotLocalSendStatus *send = NULL;
    MarmotStatus status = marmot_local_send_status(client, account, group_id, token, &send);
    if (status != MARMOT_STATUS_OK)
        reply(status);
    else if (!send)
        puts("OK\tabsent");
    else if (send->summary) {
        const char *id = send->summary->message_ids_len ? send->summary->message_ids[0] : NULL;
        printf("OK\t%" PRIu32 "\t%s\t%d\n", send->state, field(id), (int)send->summary->accept_disposition);
    } else
        printf("OK\t%" PRIu32 "\t%s\t-\n", send->state, field(send->message_id_hex));
    marmot_local_send_status_free(send);
}

static void count_messages(MarmotClient *client, const char *account, const char *group_id, const char *text)
{
    MarmotTimelineMessageQuery query = { .group_id_hex = group_id };
    MarmotTimelinePage *page = NULL;
    uintptr_t count = 0;
    for (;;) {
        MarmotTimelinePage *next = NULL;
        MarmotStatus status = marmot_timeline_messages(client, account, &query, &next);
        marmot_timeline_page_free(page);
        page = next;
        if (status != MARMOT_STATUS_OK) {
            reply(status);
            break;
        }
        for (uintptr_t i = 0; i < page->messages_len; ++i) {
            const MarmotTimelineMessageRecord *row = &page->messages[i];
            if (row->kind == CHAT_KIND && row->plaintext && strcmp(row->plaintext, text) == 0)
                ++count;
        }
        if (!page->has_more_before) {
            printf("OK\t%" PRIuPTR "\n", count);
            break;
        }
        if (page->messages_len == 0) {
            reply(MARMOT_STATUS_RUNTIME);
            break;
        }
        query.has_before = 1;
        query.before = page->messages[0].timeline_at;
        query.before_message_id = page->messages[0].message_id_hex;
    }
    marmot_timeline_page_free(page);
}

static void pending_commit(MarmotClient *client, const char *account, const char *group_id)
{
    MarmotGroupPendingCommit *commit = NULL;
    MarmotStatus status = marmot_group_pending_commit(client, account, group_id, &commit);
    if (status != MARMOT_STATUS_OK)
        reply(status);
    else if (!commit)
        puts("OK\tabsent");
    else {
        printf("OK\t%s\t", commit->commit_id_hex);
        if (commit->has_first_attempt_at)
            printf("%" PRIu64, commit->first_attempt_at);
        else
            fputs("-", stdout);
        printf("\t%" PRIuPTR "\n", commit->unconfirmed_relay_urls_len);
    }
    marmot_group_pending_commit_free(commit);
}

static void welcome(MarmotClient *client, const char *account, const char *group_id, const char *peer)
{
    MarmotPendingWelcomeDeliveryList *list = NULL;
    MarmotStatus status = marmot_pending_welcome_deliveries(client, account, &list);
    if (status != MARMOT_STATUS_OK)
        reply(status);
    else {
        const char *id = NULL;
        for (uintptr_t i = 0; i < list->len; ++i) {
            const MarmotPendingWelcomeDelivery *delivery = &list->items[i];
            if (strcmp(delivery->group_id_hex, group_id) == 0 && strcmp(delivery->recipient_hex, peer) == 0) {
                id = delivery->message_id_hex;
                break;
            }
        }
        /* Welcome debt does not expose whether its gift wrap is sealed. */
        if (id)
            printf("OK\t%s\tunknown\n", id);
        else
            puts("OK\tabsent");
    }
    marmot_pending_welcome_delivery_list_free(list);
}

static void run_maintenance(MarmotClient *client, const char *account)
{
    MarmotMaintenanceRunSummary *summary = NULL;
    MarmotStatus status = marmot_run_due_maintenance(client, account, &summary);
    if (status == MARMOT_STATUS_OK)
        printf("OK\t%" PRIu32 "\t%" PRIu32 "\t%" PRIu32 "\t%" PRIu32 "\n",
               summary->published, summary->deferred, summary->ambiguous_exposure, summary->failures);
    else
        reply(status);
    marmot_maintenance_run_summary_free(summary);
}

static void group_mls(MarmotClient *client, const char *account, const char *id)
{
    MarmotGroupDetails *details = NULL;
    MarmotStatus status = marmot_group_details(client, account, id, &details);
    if (status == MARMOT_STATUS_UNKNOWN_GROUP) {
        puts("OK\tabsent");
    } else if (status != MARMOT_STATUS_OK) {
        reply(status);
    } else {
        printf("OK\t{\"epoch\":%" PRIu64 ",\"member_count\":%" PRIu32
               ",\"lifecycle_state\":%d,\"self_membership\":%d,\"required_app_components\":",
               details->mls_state.epoch, details->mls_state.member_count,
               (int)details->mls_state.lifecycle_state, (int)details->group.self_membership);
        print_u16_array(details->mls_state.required_app_components,
                        details->mls_state.required_app_components_len);
#if MARMOT_DRIVER_HAS_REINIT_FIELDS
        printf(",\"reinitialized\":%s,\"successor_group_id_hex\":",
               details->group.reinitialized ? "true" : "false");
        print_json_string(details->group.successor_group_id_hex);
#else
        fputs(",\"reinitialized\":null,\"successor_group_id_hex\":null", stdout);
#endif
        puts("}");
    }
    marmot_group_details_free(details);
}

static void link_snapshot(MarmotClient *client, const char *account)
{
    MarmotDeviceLinkSnapshot *snapshot = NULL;
    MarmotStatus status = marmot_device_link_snapshot(client, account, &snapshot);
    if (status != MARMOT_STATUS_OK) {
        reply(status);
        marmot_device_link_snapshot_free(snapshot);
        return;
    }
    printf("OK\t{\"device_group_stalled\":%s,\"new_device\":",
           snapshot->device_group_stalled ? "true" : "false");
    if (!snapshot->new_device) {
        fputs("null", stdout);
    } else {
        const MarmotNewDeviceLinkState *nd = snapshot->new_device;
        switch (nd->tag) {
        case MARMOT_NEW_DEVICE_LINK_STATE_WAITING_FOR_ANSWER:
            fputs("{\"state\":\"waiting_for_answer\"}", stdout);
            break;
        case MARMOT_NEW_DEVICE_LINK_STATE_COMPARING:
            fputs("{\"state\":\"comparing\",\"code\":", stdout);
            print_emoji_code(nd->COMPARING.code, nd->COMPARING.code_len);
            putchar('}');
            break;
        case MARMOT_NEW_DEVICE_LINK_STATE_WAITING_FOR_OTHER_DEVICE:
            fputs("{\"state\":\"waiting_for_other_device\"}", stdout);
            break;
        case MARMOT_NEW_DEVICE_LINK_STATE_JOINING:
            fputs("{\"state\":\"joining\"}", stdout);
            break;
        case MARMOT_NEW_DEVICE_LINK_STATE_LINKED:
            fputs("{\"state\":\"linked\"}", stdout);
            break;
        case MARMOT_NEW_DEVICE_LINK_STATE_ENDED:
            printf("{\"state\":\"ended\",\"reason\":%d}", (int)nd->ENDED.reason);
            break;
        default:
            printf("{\"state\":\"other\",\"tag\":%d}", (int)nd->tag);
            break;
        }
    }
    fputs(",\"prompts\":[", stdout);
    for (uintptr_t i = 0; i < snapshot->prompts_len; ++i) {
        const MarmotDeviceLinkPrompt *p = &snapshot->prompts[i];
        if (i)
            putchar(',');
        fputs("{\"prompt_id\":", stdout);
        print_json_string(p->prompt_id);
        fputs(",\"slot_id_hex\":", stdout);
        print_json_string(p->slot_id_hex);
        switch (p->state.tag) {
        case MARMOT_DEVICE_LINK_PROMPT_STATE_PREPARING:
            fputs(",\"state\":\"preparing\"}", stdout);
            break;
        case MARMOT_DEVICE_LINK_PROMPT_STATE_COMPARING:
            fputs(",\"state\":\"comparing\",\"code\":", stdout);
            print_emoji_code(p->state.COMPARING.code, p->state.COMPARING.code_len);
            putchar('}');
            break;
        case MARMOT_DEVICE_LINK_PROMPT_STATE_LINKING:
            fputs(",\"state\":\"linking\"}", stdout);
            break;
        case MARMOT_DEVICE_LINK_PROMPT_STATE_LINKED:
            fputs(",\"state\":\"linked\"}", stdout);
            break;
        case MARMOT_DEVICE_LINK_PROMPT_STATE_ENDED:
            printf(",\"state\":\"ended\",\"reason\":%d}", (int)p->state.ENDED.reason);
            break;
        default:
            printf(",\"state\":\"other\",\"tag\":%d}", (int)p->state.tag);
            break;
        }
    }
    puts("]}");
    marmot_device_link_snapshot_free(snapshot);
}

static void linked_devices(MarmotClient *client, const char *account)
{
    MarmotLinkedDeviceList *list = NULL;
    MarmotStatus status = marmot_linked_devices(client, account, &list);
    if (status != MARMOT_STATUS_OK) {
        reply(status);
        marmot_linked_device_list_free(list);
        return;
    }
    fputs("OK\t[", stdout);
    for (uintptr_t i = 0; i < list->len; ++i) {
        const MarmotLinkedDevice *d = &list->items[i];
        if (i)
            putchar(',');
        fputs("{\"slot_id_hex\":", stdout);
        print_json_string(d->slot_id_hex);
        printf(",\"is_this_device\":%s,\"status\":%d,\"inactive\":%s,\"removal_pending\":%s}",
               d->is_this_device ? "true" : "false", (int)d->status,
               d->inactive ? "true" : "false", d->removal_pending ? "true" : "false");
    }
    puts("]");
    marmot_linked_device_list_free(list);
}

static void security_status(MarmotClient *client, const char *account)
{
#if MARMOT_DRIVER_HAS_DEVICE_SECURITY_STATUS
    MarmotDeviceSecurityStatus *sec = NULL;
    MarmotStatus status = marmot_device_security_status(client, account, &sec);
    if (status != MARMOT_STATUS_OK) {
        reply(status);
        marmot_device_security_status_free(sec);
        return;
    }
    fputs("OK\t{\"supported\":true,\"account_pq_key_hash_hex\":", stdout);
    print_json_string(sec->account_pq_key_hash_hex);
    fputs(",\"device_group\":", stdout);
    if (!sec->device_group) {
        fputs("null", stdout);
    } else {
        const MarmotDeviceGroupSecurity *dg = sec->device_group;
        fputs("{\"group_id_hex\":", stdout);
        print_json_string(dg->group_id_hex);
        printf(",\"ciphersuite\":%" PRIu16 ",\"post_quantum\":%s,\"required_app_components\":",
               dg->ciphersuite, dg->post_quantum ? "true" : "false");
        print_u16_array(dg->required_app_components, dg->required_app_components_len);
        fputs(",\"devices\":[", stdout);
        for (uintptr_t i = 0; i < dg->devices_len; ++i) {
            const MarmotDeviceGroupDeviceKey *dev = &dg->devices[i];
            if (i)
                putchar(',');
            fputs("{\"slot_id_hex\":", stdout);
            print_json_string(dev->slot_id_hex);
            printf(",\"is_this_device\":%s,\"account_pq_key_hash_hex\":",
                   dev->is_this_device ? "true" : "false");
            print_json_string(dev->account_pq_key_hash_hex);
            putchar('}');
        }
        fputs("]}", stdout);
    }
    fputs(",\"key_package_slots\":[", stdout);
    for (uintptr_t i = 0; i < sec->key_package_slots_len; ++i) {
        const MarmotKeyPackageSlotStatus *slot = &sec->key_package_slots[i];
        if (i)
            putchar(',');
        printf("{\"ciphersuite\":%" PRIu16 ",\"primary\":%s,\"slot_id_hex\":",
               slot->ciphersuite, slot->primary ? "true" : "false");
        print_json_string(slot->slot_id_hex);
        printf(",\"published\":%s,\"event_id_hex\":", slot->published ? "true" : "false");
        print_json_string(slot->event_id_hex);
        printf(",\"replacement_pending\":%s,\"account_pq_key_hash_hex\":",
               slot->replacement_pending ? "true" : "false");
        print_json_string(slot->account_pq_key_hash_hex);
        putchar('}');
    }
    puts("]}");
    marmot_device_security_status_free(sec);
#else
    (void)client;
    (void)account;
    puts("OK\t{\"supported\":false}");
#endif
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc != 3) {
        reply(MARMOT_STATUS_INVALID_ARGUMENT);
        return 1;
    }
    if (!freopen("/dev/null", "w", stderr)) {
        reply(MARMOT_STATUS_IO);
        return 1;
    }

    umask(077);
    if (mkdir(argv[1], 0700) != 0 && errno != EEXIST) {
        reply(MARMOT_STATUS_IO);
        return 1;
    }
    int root = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) {
        reply(MARMOT_STATUS_IO);
        return 1;
    }
    int vault = -1;
    if (mkdirat(root, vault_name, 0700) == 0 ? fsync(root) == 0 : errno == EEXIST)
        vault = openat(root, vault_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(root);
    if (vault < 0) {
        reply(MARMOT_STATUS_IO);
        return 1;
    }
    MarmotSecretStore store = {
        .user_data = &vault,
        .has_secret_for_label = has_label,
        .has_secret_for_account_id = has_account,
        .write_secret = write_secret,
        .load_secret = load_secret,
        .remove_secret = remove_secret,
        .free_secret = free_secret,
    };
    MarmotClientOptions options = {
        .relay_policy = MARMOT_RELAY_POLICY_ALLOW_LOOPBACK,
        .client_name = "rc-upgrade",
        .store = &store,
        .device_platform = "desktop",
        .disable_public_avatar_acquisition = 1,
    };
    const char *relays[] = { argv[2] };
    MarmotClient *client = NULL;
    MarmotDeployment *deployment = NULL;
    MarmotStatus status = marmot_deployment_neutral(&deployment);
    if (status == MARMOT_STATUS_OK)
        status = marmot_client_new_with_configuration(argv[1], relays, 1, &options, deployment, &client);
    marmot_deployment_free(deployment);
    if (status != MARMOT_STATUS_OK) {
        reply(status);
        close(vault);
        return 1;
    }

    char account[KEY_HEX_SIZE] = {0};
    char *line = NULL;
    size_t cap = 0;
    bool started = false, requested_close = false;
    ssize_t len;
    while ((len = getline(&line, &cap, stdin)) != -1) {
        if (line[len - 1] != '\n' || memchr(line, '\0', (size_t)len) || memchr(line, '\r', (size_t)len)) {
            reply(MARMOT_STATUS_INVALID_ARGUMENT);
            continue;
        }
        line[len - 1] = '\0';
        char *args[4] = { line };
        size_t n = 1;
        for (char *tab; (tab = strchr(args[n - 1], '\t')); ++n) {
            if (n == 4) {
                ++n;
                break;
            }
            *tab = '\0';
            args[n] = tab + 1;
        }
        const char *cmd = args[0];
        if (n == 1 && strcmp(cmd, "close") == 0) {
            requested_close = true;
            break;
        }
        if (n == 1 && strcmp(cmd, "capabilities") == 0) {
            printf("OK\t{\"device_security_status\":%s,\"reinit_fields\":%s}\n",
                   MARMOT_DRIVER_HAS_DEVICE_SECURITY_STATUS ? "true" : "false",
                   MARMOT_DRIVER_HAS_REINIT_FIELDS ? "true" : "false");
        } else if (n == 1 && strcmp(cmd, "start") == 0) {
            status = marmot_client_start(client);
            if (status == MARMOT_STATUS_OK)
                started = true;
            reply(status);
        } else if (n == 1 && strcmp(cmd, "setup") == 0) {
            account_lookup(client, account, ACCOUNT_CREATE, NULL, relays);
        } else if (n == 1 && strcmp(cmd, "open") == 0) {
            account_lookup(client, account, ACCOUNT_OPEN, NULL, relays);
        } else if (n == 2 && strcmp(cmd, "login") == 0) {
            account_lookup(client, account, ACCOUNT_LOGIN_NSEC, args[1], relays);
            zero_bytes(args[1], strlen(args[1]));
        } else if (n == 2 && strcmp(cmd, "setup-external") == 0) {
            account_lookup(client, account, ACCOUNT_LOGIN_EXTERNAL, args[1], relays);
            zero_bytes(args[1], strlen(args[1]));
        } else if (!account[0]) {
            reply(MARMOT_STATUS_UNKNOWN_ACCOUNT);
        } else if (n == 1 && strcmp(cmd, "restore-signer") == 0) {
            restore_signer(client, account);
        } else if (n == 1 && strcmp(cmd, "maintenance") == 0) {
            run_maintenance(client, account);
        } else if (n == 3 && strcmp(cmd, "create") == 0) {
            create_group(client, account, args[1], args[2]);
        } else if (n == 2 && strcmp(cmd, "join") == 0) {
            MarmotAppGroupRecord *record = NULL;
            status = marmot_accept_group_invite(client, account, args[1], &record);
            marmot_app_group_record_free(record);
            reply(status);
        } else if (n == 2 && strcmp(cmd, "group") == 0) {
            group(client, account, args[1], started);
        } else if (n == 2 && strcmp(cmd, "group-mls") == 0) {
            group_mls(client, account, args[1]);
        } else if (n == 1 && strcmp(cmd, "link-start") == 0) {
            MarmotDeviceLinkSnapshot *snapshot = NULL;
            status = marmot_start_device_link(client, account, &snapshot);
            marmot_device_link_snapshot_free(snapshot);
            reply(status);
        } else if (n == 1 && strcmp(cmd, "link-snapshot") == 0) {
            link_snapshot(client, account);
        } else if (n == 1 && strcmp(cmd, "link-confirm") == 0) {
            MarmotDeviceLinkSnapshot *snapshot = NULL;
            status = marmot_confirm_device_link_match(client, account, &snapshot);
            marmot_device_link_snapshot_free(snapshot);
            reply(status);
        } else if (n == 3 && strcmp(cmd, "link-approve") == 0) {
            MarmotDeviceLinkSnapshot *snapshot = NULL;
            status = marmot_link_device(client, account, args[1], args[2], 1, 1, &snapshot);
            marmot_device_link_snapshot_free(snapshot);
            reply(status);
        } else if (n == 1 && strcmp(cmd, "linked-devices") == 0) {
            linked_devices(client, account);
        } else if (n == 1 && strcmp(cmd, "security-status") == 0) {
            security_status(client, account);
        } else if (n == 4 && strcmp(cmd, "send") == 0) {
            send_text(client, account, args[1], args[2], args[3]);
        } else if (n == 3 && strcmp(cmd, "send-status") == 0) {
            send_status(client, account, args[1], args[2]);
        } else if (n == 3 && strcmp(cmd, "count") == 0) {
            count_messages(client, account, args[1], args[2]);
        } else if (n == 2 && strcmp(cmd, "pending") == 0) {
            pending_commit(client, account, args[1]);
        } else if (n == 3 && strcmp(cmd, "welcome") == 0) {
            welcome(client, account, args[1], args[2]);
        } else if (n == 3 && strcmp(cmd, "rename") == 0) {
            MarmotSendSummary *summary = NULL;
            status = marmot_update_group_profile(client, account, args[1], args[2], NULL, &summary);
            if (status == MARMOT_STATUS_OK)
                printf("OK\t%d\n", (int)summary->accept_disposition);
            else
                reply(status);
            marmot_send_summary_free(summary);
        } else {
            reply(MARMOT_STATUS_INVALID_ARGUMENT);
        }
    }
    free(line);
    status = marmot_client_shutdown_and_close(client);
    marmot_client_free(client);
    close(vault);
    if (requested_close)
        reply(status);
    return status == MARMOT_STATUS_OK ? 0 : 1;
}
