# Keep discovery and target transport bounded

Selected activity defines the contacts it authorizes. A provider's result links can be saved without fetching their destinations. Keeping authenticated requests at the provider also avoids sending its credentials to a redirect target.

Read-only endpoint probes limit side effects. Generic OPTIONS success can occur on a missing path, and an absent response leaves the check unresolved. HTTP scheme detection itself consumes a request. Independent probe bounds let the rest of the run continue if one host stalls or returns unusable data.
