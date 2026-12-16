*Requires Nexus Launcher 0.6.0.*

- **Install and Resume:** Keep valid checkpoints throughout large download journals instead of discarding records beyond 64 MiB. If a journal cannot be read safely, keep the downloaded files and stop with a clear error. Use Launcher 0.6.2 for the matching launcher changes.
- **Account checks:** Reuse short-lived sign-in tickets and check saved accounts and offline permissions without refreshing or writing credentials as part of the check.
- **Sign out:** Remove signed-in accounts without resetting the device registration.
- **Microsoft Store licenses:** Bind results to the license session that issued them. The updated Standard and CachyOS runtimes can reuse verified ownership lookups in supported games.
