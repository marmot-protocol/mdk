# Merge through a merge queue

For land-change step 7, when the base branch has a merge queue. Do not use `gh
pr merge` on a queued branch.

Enqueue the reviewed head. `expectedHeadOid` makes the enqueue fail if the PR
head has moved:

```sh
gh api graphql \
  -f query='mutation($id: ID!, $oid: GitObjectID!) { enqueuePullRequest(input: {pullRequestId: $id, expectedHeadOid: $oid}) { mergeQueueEntry { position } } }' \
  -f id="$(gh pr view <pr> --json id -q .id)" \
  -f oid=<sha>
```

An enqueue refused with `Required status check "<name>" is expected` means CI
has not finished on the head yet. Wait and enqueue again.

Then own the queue run until the PR merges. If your host watches pull requests,
let it wake you (step 5). No command waits for a queue, so without a watch stay
in your turn and check every few minutes:

```sh
gh api graphql -F owner='{owner}' -F repo='{repo}' -F n=<pr> -f query='
query($owner: String!, $repo: String!, $n: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $n) {
      state isInMergeQueue
      timelineItems(last: 1, itemTypes: [ADDED_TO_MERGE_QUEUE_EVENT, REMOVED_FROM_MERGE_QUEUE_EVENT]) {
        nodes {
          __typename
          ... on AddedToMergeQueueEvent { createdAt }
          ... on RemovedFromMergeQueueEvent { createdAt reason }
        }
      }
    }
  }
}'
```

Judge only the latest queue event:

- `state: MERGED`: done.
- Latest is `AddedToMergeQueueEvent`: queued, keep waiting. A rebuild because
  a PR ahead of yours failed is not your failure.
- Latest is `RemovedFromMergeQueueEvent` after your enqueue, with the PR
  still `OPEN`: the queue ejected it, and `reason` says why. Find its run
  (its branch is `gh-readonly-queue/<base>/pr-<pr>-<sha>`):

  ```sh
  gh run list --event merge_group --limit 50 \
    --json databaseId,headBranch,conclusion,createdAt,workflowName \
    --jq '.[] | select(.headBranch | startswith("gh-readonly-queue/<base>/pr-<pr>-"))'
  ```

  Classify the failure with the step 5 table, fix it, bring the PR back to
  ready, and enqueue again.
- No queue event since your enqueue: not recorded yet, check again.
