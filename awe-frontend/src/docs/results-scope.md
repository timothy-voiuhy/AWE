# Results scope filtering

The Results toolbar offers All scopes, In scope only, Out of scope only, and
Unknown scope. All scopes is the default. The choice is saved per project,
alongside the category, session, source, search, selection, and scroll position.
Category counts, source tabs, selection actions, and CSV export use the scoped
results.

The project and session result APIs return an `in_scope` field: `true`, `false`,
or `null`. Each read calculates it from the current project scope using the
proxy's scope matcher. Explicit exclusions take precedence. Existing stored
results are not modified. Use Refresh results after changing scope, or return
to Results to fetch the current classification.

Classification uses the result's endpoint or owning host. DNS records use their
owner name, not an address or CNAME answer. Redirect destinations and related
host provenance do not determine ownership. Fuzz results resolve their path
against their base URL before applying URL rules.

Unknown scope includes records without a reliable target, such as wordlists or
technology names without endpoints, and invalid scope configurations. A bare
host is also unknown when matching a URL rule would require a scheme, port, or
path that the record does not supply. Unknown results remain available through
their own filter.
