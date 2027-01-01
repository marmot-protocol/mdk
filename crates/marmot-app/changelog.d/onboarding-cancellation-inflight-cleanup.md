### Fixed

- Retrying or re-running `cancel_onboarding` immediately after a previous onboarding cancellation finishes can no longer
  attach to the completed task's cached outcome before it is unregistered, which could fail an immediate retry or leave
  an account signed in without archiving its checkpoint.
