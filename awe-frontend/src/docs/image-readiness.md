# Tool images and execution prerequisites

The Docker Images tab has compact All, Installed, Uninstalled, and Outdated filters. Filter counts represent tool cards and match the category totals. A separate summary shows the number of unique image references used by the visible tools; several tools may share one image. Installed includes outdated images. The lower inventory follows the filter and contains actual installed images.

Availability checks resolve the required Docker reference exactly. An omitted tag means `latest`; another version in the same repository does not satisfy the requirement.

Use **Check updates** to compare installed registry images against their registry digests. This checks metadata without pulling or replacing images. Shared references are checked once, with four concurrent requests and a 15-second Docker request timeout. Registry results are cached for 15 minutes in the backend process and reset on backend restart. Successful pulls invalidate the affected cache entry. Access errors, rate limits, and missing digest provenance appear as unknown, never current or outdated guesses.

Local builds performed through AWE carry a fingerprint of their Docker build context, respecting `.dockerignore`. Source changes mark them outdated. Older images without this label show unknown until rebuilt. Matching build sources do not establish that upstream base images or packages are current. Rebuild explicitly to refresh those dependencies; AWE build operations request fresh base images. Pull/Build buttons update one tool's shared image and show operation logs.

Opening a transform run checks every dependent tool, including composite stages. Checks cover registration, exact image availability/Docker access, required structured-output parsers, and custom parser-file existence and Python syntax. Logs-only tools and interactive tools without structured output do not require a parser.

Missing dependencies block execution with Build/Pull actions or a link to manage the tool definition. Image setup logs stay in the run interface, and prerequisites refresh when setup finishes. Recheck after repairing a parser. Known outdated images warn but remain runnable. Update checks and image setup do not execute the transform against its target.

The backend repeats preflight before starting a graph transform, resuming a transform, or launching a tool directly. Resume checks happen before interrupted-container cleanup. UI checks are advisory; backend checks enforce readiness even for direct API callers. Scope, credentials, inputs, and active-operation approval remain subject to the existing run validation.

API endpoints:

- `POST /api/v1/docker/images/check-updates`: check shared image references and return their states.
- `GET /api/v1/docker/tools/{key}/preflight`: inspect one tool's execution prerequisites.
- `GET /api/v1/projects/{project_id}/transform-preflight?transform_id=…`: inspect all tools in a transform.

Registry inspection uses the [Docker SDK registry metadata API](https://docker-py.readthedocs.io/en/stable/images.html#docker.models.images.ImageCollection.get_registry_data).

## Build and pull history

Build and pull logs appear inline inside each tool card in **Docker → Images**.
The image action is **Build** before installation and **Rebuild** when installed
(or **Pull**/**Repull** for registry images). Clicking the action opens the **Logs** drawer immediately
with a starting status while the request is being accepted. Request failures are
shown inline. A new operation stays visible while history refreshes, and starting
another attempt reopens a collapsed drawer. When a tool has multiple attempts,
the drawer includes an attempt selector. Failed attempts retain their error and
captured output; retry creates a new attempt and preserves the previous result.
Copy, clear the visible output, reload, or cancel from the inline controls.

Changing filters can hide a tool card; switching back restores its saved logs.
Docker remembers the tab, image filter, expanded categories, selected log attempts,
open drawers, and page scroll position when you navigate away or refresh. Explicit
tab links still open the requested tab. View preferences stay on this machine;
launch credentials and execution approval are not saved as view preferences.

Image availability (Installed/Uninstalled) is separate from operation status. A
failed build can leave an image uninstalled, or leave a previous version installed.
Batch operations report failure if any included image fails. After a backend
restart, interrupted operations are marked failed with their captured output and
an explicit interruption message; Docker may still have independent work in flight.

History is saved in the workspace's `.awe-docker-operations.json`. It retains up to
1,000 operations and the last 2,000 log entries per operation; the interface loads
the latest 100 image operations for the inline drawers. Logs from attempts absent from that saved
history cannot be reconstructed by this interface. Restart AWE/backend after this
update to enable image history queries.
