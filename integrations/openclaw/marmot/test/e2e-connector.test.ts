import { spawn, type ChildProcess } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";
// The test helper exercises the installed host loader facade without relying
// on private declarations or removed cache-reset exports.
import {
  clearPluginRegistryLoadCache,
  loadOpenClawPlugins,
} from "./openclaw-loader.js";

import { MarmotAgentControlClient } from "../src/client.js";
import { resolveMarmotAccount } from "../src/config.js";
import {
  createMarmotInboundDispatcher,
  type MarmotDispatchClient,
  type OpenClawChannelRuntime,
} from "../src/dispatch.js";
import {
  resetMarmotInboundAccountsForTests,
  startMarmotInbound,
  type InboundPluginApi,
} from "../src/inbound-runtime.js";
import { resetMarmotInboundRuntimeForTests } from "../src/runtime-state.js";
import { testAllowlistAuthorizer, testInboundActor } from "./sender-policy-fixtures.js";

const RUN_CONNECTOR_E2E = process.env.MARMOT_OPENCLAW_CONNECTOR_E2E === "1";
const maybeDescribe = RUN_CONNECTOR_E2E ? describe : describe.skip;

const ACCOUNT_ID_HEX = "11".repeat(32);
const GROUP_ID_HEX = "22".repeat(32);
const SENDER_ACCOUNT_ID_HEX = "44".repeat(32);

interface DebugRecordedFinalSend {
  account_id_hex: string;
  group_id_hex: string;
  text: string;
  reply_to_message_id_hex?: string | null;
  message_ids_hex: string[];
}

interface DebugRecordedFinalsResponse {
  type: "debug_recorded_finals";
  sends: DebugRecordedFinalSend[];
}

function repoRoot(): string {
  return join(import.meta.dirname, "..", "..", "..", "..");
}

async function waitFor<T>(
  probe: () => Promise<T | null | undefined> | T | null | undefined,
  options: { timeoutMs?: number; intervalMs?: number; label?: string } = {},
): Promise<T> {
  const deadline = Date.now() + (options.timeoutMs ?? 30_000);
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const value = await probe();
      if (value) {
        return value;
      }
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, options.intervalMs ?? 50));
  }
  const suffix = lastError instanceof Error ? `: ${lastError.message}` : "";
  throw new Error(`${options.label ?? "waitFor"} timed out${suffix}`);
}

async function stopProcess(proc: ChildProcess): Promise<void> {
  if (proc.exitCode !== null || proc.signalCode !== null) {
    return;
  }
  proc.kill("SIGTERM");
  await Promise.race([
    new Promise<void>((resolve) => proc.once("exit", () => resolve())),
    new Promise<void>((resolve) => setTimeout(resolve, 5_000)),
  ]);
  if (proc.exitCode === null && proc.signalCode === null) {
    proc.kill("SIGKILL");
  }
}

async function recordedFinals(
  client: MarmotAgentControlClient,
): Promise<DebugRecordedFinalsResponse> {
  return (await client.request({
    type: "debug_recorded_finals",
  })) as unknown as DebugRecordedFinalsResponse;
}

async function readOpenClawGatewayComposeEnv(): Promise<Record<string, string>> {
  const compose = await readFile(join(repoRoot(), "docker-compose.yml"), "utf8");
  const env: Record<string, string> = {};
  let inGateway = false;
  let inEnv = false;
  for (const line of compose.split(/\r?\n/)) {
    if (!inGateway) {
      if (line === "  openclaw-gateway:") {
        inGateway = true;
      }
      continue;
    }
    if (/^  \S/.test(line)) {
      break;
    }
    if (!inEnv) {
      if (line === "    environment:") {
        inEnv = true;
      }
      continue;
    }
    if (/^    \S/.test(line)) {
      break;
    }
    const match = line.match(/^      ([A-Z0-9_]+):\s*(.*?)\s*$/);
    if (!match) {
      continue;
    }
    let value = match[2]!;
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    const defaultMatch = value.match(/^\$\{[A-Z0-9_]+:-([^}]*)\}$/);
    if (defaultMatch) {
      value = defaultMatch[1]!;
    }
    env[match[1]!] = value;
  }
  return env;
}

afterEach(() => {
  resetMarmotInboundAccountsForTests();
  resetMarmotInboundRuntimeForTests();
  clearPluginRegistryLoadCache();
});

describe("openclaw-gateway Compose offline harness config", () => {
  it("activates unmentioned inbound messages without a group_info account lookup", async () => {
    const composeEnv = await readOpenClawGatewayComposeEnv();
    expect(composeEnv.MARMOT_NO_DEFAULT_RELAYS).toBe("1");
    expect(composeEnv.MARMOT_RELAYS).toBe("");
    expect(composeEnv.MARMOT_AGENT_DEBUG_CONTROLS).toBe("1");
    expect(composeEnv.MARMOT_AGENT_DEV_ALLOW_ANY_INVITES).toBeUndefined();
    expect(composeEnv.MARMOT_ACCOUNT_ID_HEX).toBe(ACCOUNT_ID_HEX);
    expect(composeEnv.MARMOT_GROUP_ACTIVATION).toBe("always");

    const resolved = resolveMarmotAccount(undefined, "default", {
      env: {
        ...composeEnv,
        MARMOT_ALLOWED_USERS: SENDER_ACCOUNT_ID_HEX,
      },
      homeDir: () => "/tmp",
      readTextFile: () => "tok",
    });
    expect(resolved.marmotAccountIdHex).toBe(ACCOUNT_ID_HEX);
    expect(resolved.groupActivation).toBe("always");

    const offlineClient: MarmotDispatchClient = {
      groupInfo: async () => {
        throw new Error("account_not_found");
      },
      downloadMedia: async () => {
        throw new Error("account_not_found");
      },
      timelineList: async () => {
        throw new Error("account_not_found");
      },
    };
    const runtimeChannel: OpenClawChannelRuntime = {
      routing: {
        resolveAgentRoute: () => ({
          agentId: "main",
          accountId: "default",
          sessionKey: `agent:main:marmot:group:${GROUP_ID_HEX}`,
        }),
      },
      session: {
        resolveStorePath: () => join("/tmp", "openclaw-compose-harness-sessions.json"),
        recordInboundSession: () => {},
      },
      reply: {
        dispatchReplyWithBufferedBlockDispatcher: async (params: unknown) => {
          const typed = params as {
            dispatcherOptions: {
              deliver: (payload: { text: string }, info: { kind: "final" }) => Promise<void>;
            };
          };
          await typed.dispatcherOptions.deliver(
            { text: "marmot-offline-reply" },
            { kind: "final" },
          );
        },
      },
    };
    const delivered: Array<{ text?: string; replyToId?: string }> = [];
    const deliverInboundReply = async (params: {
      payload?: { text?: string };
      replyToId?: string;
    }) => {
      delivered.push({ text: params.payload?.text, replyToId: params.replyToId });
      return { status: "handled_visible" as const, delivery: {} };
    };

    const message = {
      accountIdHex: ACCOUNT_ID_HEX,
      groupIdHex: GROUP_ID_HEX,
      messageIdHex: "a1".repeat(32),
      senderAccountIdHex: SENDER_ACCOUNT_ID_HEX,
      sender: testInboundActor(SENDER_ACCOUNT_ID_HEX),
      text: "hello",
      mentionsSelf: false,
    };

    const dispatch = createMarmotInboundDispatcher({
      cfg: {},
      runtimeChannel,
      client: offlineClient,
      channelAccountId: "default",
      groupActivation: resolved.groupActivation,
      mentionPatterns: resolved.mentionPatterns,
      authorizer: testAllowlistAuthorizer(ACCOUNT_ID_HEX, [SENDER_ACCOUNT_ID_HEX]),
      deliverInboundReply: deliverInboundReply as never,
    });
    expect(await dispatch(message)).toBe(true);
    expect(delivered).toEqual([{ text: "marmot-offline-reply", replyToId: "a1".repeat(32) }]);

    delivered.length = 0;
    const mentionDispatch = createMarmotInboundDispatcher({
      cfg: {},
      runtimeChannel,
      client: offlineClient,
      channelAccountId: "default",
      groupActivation: "mention",
      mentionPatterns: [],
      authorizer: testAllowlistAuthorizer(ACCOUNT_ID_HEX, [SENDER_ACCOUNT_ID_HEX]),
      deliverInboundReply: deliverInboundReply as never,
    });
    expect(await mentionDispatch(message)).toBe(false);
    expect(delivered).toEqual([]);
  });
});

maybeDescribe("OpenClaw Marmot connector E2E", () => {
  it(
    "keeps sequential and restarted inbound replies on the source Marmot group",
    async () => {
      // wn-agent requires every ancestor of its exclusive home to be owned and
      // non-writable by other users, and Unix sockets have a short path limit.
      // A direct /tmp child fails the first invariant while a deep worktree path
      // can fail the second, so use the user's short, owned cache root.
      const cacheRoot = process.env.XDG_CACHE_HOME?.trim() || join(homedir(), ".cache");
      await mkdir(cacheRoot, { recursive: true, mode: 0o700 });
      const tempRoot = await mkdtemp(join(cacheRoot, "openclaw-e2e-"));
      const marmotHome = join(tempRoot, "marmot-home");
      const socketPath = join(tempRoot, "a.sock");
      const proc = spawn(
        "cargo",
        [
          "run",
          "-q",
          "-p",
          "agent-connector",
          "--bin",
          "wn-agent",
          "--",
          "--home",
          marmotHome,
          "--socket",
          socketPath,
          "--debug-controls",
          // Stay offline: without relays from the flag or environment,
          // `serve` would otherwise use the public default relays.
          "--no-default-relays",
        ],
        {
          cwd: repoRoot(),
          env: {
            ...process.env,
            MARMOT_RELAYS: undefined,
            MARMOT_RELAY: undefined,
            RUST_LOG: process.env.RUST_LOG ?? "warn",
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      const stdout: string[] = [];
      const stderr: string[] = [];
      proc.stdout.on("data", (chunk) => stdout.push(String(chunk)));
      proc.stderr.on("data", (chunk) => stderr.push(String(chunk)));

      try {
        const client = new MarmotAgentControlClient({
          socketPath,
          requestTimeoutMs: 5_000,
        });
        await waitFor(
          async () => {
            await recordedFinals(client);
            return true;
          },
          { timeoutMs: 60_000, label: "wn-agent debug control socket" },
        );

        let readyCount = 0;
        const pluginRoot = join(import.meta.dirname, "..");
        const api: InboundPluginApi = {
          config: {
            plugins: {
              allow: ["marmot"],
              load: { paths: [pluginRoot] },
              entries: { marmot: { enabled: true } },
            },
            channels: {
              marmot: {
                socketPath,
                accountIdHex: ACCOUNT_ID_HEX,
                groupIdHex: GROUP_ID_HEX,
                profileNameOnboarding: false,
                senderPolicy: { allowedUsers: [SENDER_ACCOUNT_ID_HEX] },
              },
            },
          },
          logger: {
            info: (message) => {
              if (message.includes("inbound subscription established")) {
                readyCount += 1;
              }
            },
            warn: (message: string) => stderr.push(`plugin: ${message}\n`),
          },
        };

        // Load and activate the actual plugin so OpenClaw's production helper
        // resolves the registered Marmot message adapter and checks its declared
        // durable-final capabilities before sending.
        const registry = loadOpenClawPlugins({
          config: api.config as never,
          activationSourceConfig: api.config as never,
          workspaceDir: tempRoot,
          onlyPluginIds: ["marmot"],
          activate: true,
          loadModules: true,
          cache: false,
          mode: "full",
          throwOnLoadError: true,
        });
        expect(registry.channels.find((entry) => entry.plugin.id === "marmot")?.plugin.message)
          .toBeDefined();

        const runtimeChannel: OpenClawChannelRuntime = {
          routing: {
            resolveAgentRoute: () => ({
              agentId: "main",
              accountId: "default",
              sessionKey: `agent:main:marmot:group:${GROUP_ID_HEX}`,
            }),
          },
          session: {
            resolveStorePath: () => join(tempRoot, "sessions.json"),
            recordInboundSession: () => {},
          },
          reply: {
            dispatchReplyWithBufferedBlockDispatcher: async (params: unknown) => {
              const typed = params as {
                ctx: { MessageSid: string };
                dispatcherOptions: {
                  deliver: (
                    payload: { text: string },
                    info: { kind: "final" },
                  ) => Promise<void>;
                };
              };
              await typed.dispatcherOptions.deliver(
                { text: `marmot-e2e-ok:${typed.ctx.MessageSid.slice(0, 2)}` },
                { kind: "final" },
              );
            },
          },
        };
        const composeEnv = await readOpenClawGatewayComposeEnv();
        const resolvedCompose = resolveMarmotAccount(undefined, "default", {
          env: {
            ...composeEnv,
            MARMOT_AGENT_SOCKET: socketPath,
            MARMOT_ALLOWED_USERS: SENDER_ACCOUNT_ID_HEX,
          },
          homeDir: () => tempRoot,
          readTextFile: () => "",
        });
        expect(resolvedCompose.groupActivation).toBe("always");

        const dispatch = createMarmotInboundDispatcher({
          cfg: api.config,
          runtimeChannel,
          client: client as unknown as MarmotDispatchClient,
          channelAccountId: "default",
          groupActivation: resolvedCompose.groupActivation,
          mentionPatterns: resolvedCompose.mentionPatterns,
          authorizer: testAllowlistAuthorizer(ACCOUNT_ID_HEX, [SENDER_ACCOUNT_ID_HEX]),
        });
        const runInbound = () =>
          startMarmotInbound(api, dispatch, {
            channelAccountId: "default",
            clientFactory: () => client,
          });

        let stopInbound = runInbound();
        try {
          await waitFor(() => readyCount === 1, { label: "initial inbound subscription" });
          const messageIds = ["a1", "a2", "a3"].map((byte) => byte.repeat(32));
          for (const messageIdHex of messageIds.slice(0, 2)) {
            await client.request({
              type: "debug_inject_inbound",
              account_id_hex: ACCOUNT_ID_HEX,
              group_id_hex: GROUP_ID_HEX,
              message_id_hex: messageIdHex,
              sender_account_id_hex: SENDER_ACCOUNT_ID_HEX,
              text: "ping from connector",
            });
          }
          await waitFor(async () => (await recordedFinals(client)).sends.length === 2, {
            label: "two sequential final sends",
          });

          stopInbound();
          stopInbound = runInbound();
          await waitFor(() => readyCount === 2, { label: "restarted inbound subscription" });
          await client.request({
            type: "debug_inject_inbound",
            account_id_hex: ACCOUNT_ID_HEX,
            group_id_hex: GROUP_ID_HEX,
            message_id_hex: messageIds[2]!,
            sender_account_id_hex: SENDER_ACCOUNT_ID_HEX,
            text: "ping after restart",
          });
          const finals = await waitFor(async () => {
            const recorded = await recordedFinals(client);
            return recorded.sends.length === 3 ? recorded.sends : null;
          }, { label: "post-restart final send" });

          expect(
            finals.map((send) => ({
              groupIdHex: send.group_id_hex,
              replyToId: send.reply_to_message_id_hex,
            })),
          ).toEqual(
            messageIds.map((messageIdHex) => ({
              groupIdHex: GROUP_ID_HEX,
              replyToId: messageIdHex,
            })),
          );
        } finally {
          stopInbound();
        }
      } catch (error) {
        const detail = [
          error instanceof Error ? error.message : String(error),
          stdout.length ? `stdout:\n${stdout.join("")}` : "",
          stderr.length ? `stderr:\n${stderr.join("")}` : "",
        ]
          .filter(Boolean)
          .join("\n\n");
        throw new Error(detail);
      } finally {
        await stopProcess(proc);
        await rm(tempRoot, { recursive: true, force: true });
      }
    },
    90_000,
  );
});
