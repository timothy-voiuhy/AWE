# In-scope interception

On a project's **Intercept** page, turn on **In scope only** to intercept only URLs allowed by that project's target and saved scope rules. **Enable intercept** remains a separate control: the scope filter can be prepared while interception is off.

The filter uses domain, wildcard, URL-prefix and hostname-regex entries, with exclusions taking priority. With no explicit inclusions, the project target and its allowed subdomains define the scope. URL entries honor scheme, host, port, path case and optional query prefixes. Host patterns further restrict the URLs admitted by scope; leaving host patterns empty adds no further restriction.

This is enforced before requests enter the proxy queue, across HTTP/1.1, HTTP/2 and HTTP/3. Out-of-scope traffic forwards normally. Enabling a stricter filter releases affected queued requests with their original headers and bytes. Scope edits take effect live, including for requests already waiting. Invalid or unavailable scope information does not expand interception to other sites.

The interception service is global. The scope filter is bound to the project where it was enabled. Navigating to another project does not silently change the binding; that page identifies the different binding and offers **In scope only** to switch it. Explicitly marked traffic belonging to a different project is passed through; unassigned external browsers are checked against the chosen project's scope. Settings last for the current proxy run and survive UI navigation/reloads.

The public proxy settings API accepts `intercept_in_scope_only` and `intercept_project_id`. AWE resolves the project directory internally rather than accepting filesystem paths from clients. The project interception API also accepts optional `in_scope_only`; omitting it preserves the existing scope mode.

A proxy process started before this feature was installed needs one restart to load the new filter.
