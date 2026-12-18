# Nebula Secrets

Nebula Secrets is a development-team vault built with React, Vite, and Convex. It stores Login, API Key, License Key, Webhook Subscription, and Web.Config values per environment, with user-private Local values and shared Development, UAT, and Production values.

## Features

- WorkOS AuthKit authentication with token validation in Convex
- Developer, Admin, and System Administrator roles
- System Administrator-managed authentication provider settings
- Invitation-only identity linking by normalized WorkOS email
- Admin-managed environment access
- User-private Local values and shared Development, UAT, and Production values
- Browser-encrypted secrets, notes, and file attachments
- Per-browser device enrollment with trusted-device approval and revocation
- Projects, version history, archive support, and privacy-safe audit events
- Responsive desktop and mobile interface

## Security model

Every protected Convex function derives the current Nebula user from `ctx.auth.getUserIdentity()` and a server-side identity link. Browser-supplied user IDs are never accepted as proof of identity. Because WorkOS access tokens do not include email by default, the server resolves the authenticated token subject through the WorkOS User Management API and links only the verified profile returned by WorkOS. WorkOS is the only supported provider today; the provider registry and configuration record are designed to accept additional providers later.

Sensitive payloads are encrypted in the browser with AES-256-GCM. Each payload has a random data key wrapped by an environment key using AES-KW. Every browser generates its own RSA-OAEP encryption key and ECDSA approval-signing key. The non-exportable private keys remain in IndexedDB, while environment keys are stored as separate encrypted envelopes for each approved device.

Convex stores ciphertext, wrapped keys, public keys, environment grants, provider metadata, and minimal audit metadata. Vault values, notes, filenames and file contents stay encrypted. The backend uses a separate WorkOS API key from its deployment environment to verify user profiles.

## Configure WorkOS

1. Create or select a WorkOS AuthKit application. For local development, allow the origin `http://localhost:5173`, set the redirect URI to `http://localhost:5173/callback`, and set the sign-in endpoint to `http://localhost:5173/login`.
2. Store the WorkOS API key in the Convex deployment environment. Never use a `VITE_` prefix for it.
3. Configure the Convex deployment:

```powershell
npx convex env set WORKOS_CLIENT_ID client_...
npx convex env set WORKOS_API_KEY
npx convex env set NEBULA_BOOTSTRAP_ADMIN_EMAIL administrator@example.com
```

4. Configure the public frontend values in `.env.local`:

```text
VITE_WORKOS_CLIENT_ID=client_...
VITE_WORKOS_REDIRECT_URI=http://localhost:5173/callback
```

The checked-in `convex.json` configures AuthKit for local and production deployments. Nestra-Provision manages branch callbacks and WorkOS Staging credentials for previews.

## Run locally

```powershell
npm install
npm run dev
```

The development command serves [http://localhost:5173](http://localhost:5173). The first authenticated user must match `NEBULA_BOOTSTRAP_ADMIN_EMAIL` when that variable is set. That user initializes the vault as the first System Administrator and creates the browser-held encryption keys.

### Moving an enrolled browser from 127.0.0.1 to localhost

Browser keys are specific to each origin. Keep the old browser profile and its site data until the new device can unlock the vault.

1. In WorkOS Staging, allow both `http://127.0.0.1:5173` and `http://localhost:5173` as CORS origins and register each origin with `/callback` appended as a redirect URI. Both are listed in `convex.json`. With either standard local callback configured, the development app returns to the origin where sign-in began.
2. Keep `npm run dev` running. Open [http://127.0.0.1:5173](http://127.0.0.1:5173) in the enrolled profile. If localhost listens only on IPv6 and the old address is unreachable, run `npx vite --host 127.0.0.1 --port 5173 --strictPort` in a second terminal in the same checkout. Both tabs must use the same Convex deployment.
3. Sign in on both origins with the same account. Request access on localhost. On the old origin, open **Devices**, compare the verification code and approve the new device. Confirm that localhost can unlock the vault before retiring the old device. Use localhost for passkey registration.

Additional users are invited by email from **Admin > Users & access**. On first sign-in, the exact normalized WorkOS email is linked to the invitation, after which the user enrolls a device key. A System Administrator configures provider metadata and performs staged verification from **Authentication**.

### Approving additional devices

New devices can only be approved from an already approved browser signed into **the same account that requested access**. Signing into the same account in a new browser is not enough: the approving browser must already hold that account's device keys. Use the browser profile and website address where the account previously opened the vault successfully.

Admins and System Administrators cannot approve another user's device. The **Workspace devices** table lets System Administrators view and revoke devices, but each user must approve their own additional devices.

1. In the new browser or profile, sign in and request device access. A six-digit verification code appears.
2. In an already approved browser, sign into the same account and open **Devices**.
3. Find the request under **Pending requests**, compare the verification code with the new browser, and select **Approve**.

If the approval action is missing, check that both browsers are signed into the same account, then refresh the approved browser's Devices page. Requests expire after 15 minutes; if a request has expired, select **Remove and request again** in the new browser before repeating the steps.

The trusted browser decrypts its environment keys locally, re-wraps them to the new browser's public key, and signs the approval; private keys never leave either browser.

Devices can be renamed or revoked from **Devices**. Revocation removes their server-held key envelopes and blocks future device-authorized reads, but cannot erase plaintext or keys that a compromised browser previously cached. If every approved browser is lost, private Local values are intentionally unrecoverable in this release.

### Existing workspaces

New identity fields are optional so the schema can be deployed before accounts are linked. An existing Admin whose email matches the first WorkOS sign-in is promoted to System Administrator when no System Administrator exists. If the stored email must change, set `NEBULA_BOOTSTRAP_ADMIN_EMAIL` to the approved WorkOS email before linking.

The device migration follows a widen-and-migrate rollout: legacy user keys and envelopes remain available while device-scoped records are introduced. Existing browsers automatically claim the matching backfilled device without exporting their private key. Bounded, resumable backfill and inspection helpers are in `convex/devices.ts`.

## Authentication administration

The database stores only public provider configuration: provider ID, WorkOS Client ID, redirect URI, optional allowed email domains, provisioning mode, and staged/verified/enforced state. Provider credentials remain deployment secrets.

The current provider registry contains WorkOS only. Adding another provider requires extending the provider validator and registry, adding its trusted issuer/JWKS configuration to `convex/auth.config.ts`, implementing its frontend adapter, and adding provider-specific validation. The role and UI boundaries already reserve provider changes for System Administrators.

## Agent access

An approved browser can release one field of a shared credential to a paired MCP runtime. Each registration belongs to the user who creates it and covers one project and environment. Choose individual secrets or explicitly include all current and future supported secrets. The catalogue contains names, field types, versions and scope. Login passwords, API keys, introducer API keys, license keys and webhook secrets are supported. Local values, Web.Config, notes, attachments and other fields stay out of the delivery.

### Configure the vault

1. Set `NEBULA_ORIGIN` in Convex to the exact HTTPS vault origin, with no trailing slash. This sets the passkey relying party and allowed origin. For development use `http://localhost:5173` and configure the matching WorkOS origin and callback.
2. In an approved browser open **Agent access** and register a passkey. Each approving browser needs its own registration. A lost passkey can be retired by revoking that browser from Devices and enrolling a fresh browser.
3. For optional Web Push, generate a VAPID key pair privately (`npx web-push generate-vapid-keys`). Set `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` and `VAPID_SUBJECT` (a mailto contact) in Convex. Enable notifications on each approving device. On iOS install the vault on the Home Screen first. The notification opens the vault and contains no credential names. The in-app queue works independently of push.
4. Choose **Prepare approval** to decrypt and seal the field locally. Agent delivery accepts a nonempty field up to 32 KiB (32,768 UTF-8 bytes). This limit leaves ordinary vault storage unchanged. **Approve with passkey** starts verification directly from your second click. Only a verified approval sends the sealed field to Convex. Preparing a different request replaces the previous challenge on that device.

### Pair a runtime

Use Node 22.13+ with dependencies installed by `npm ci`. Run the following as the OS account that will own the MCP process, using a private directory outside the checkout.

```sh
mkdir -m 700 ~/.nebula-agent
export NEBULA_KEY_FILE="$HOME/.nebula-agent/identity.pk8"
npm run --silent agent -- init
```

This writes a new P-256 signing key exclusively and prints the public key. In **Register agent**, paste the public key, assign a recognizable label and machine, select a scope and choose a delivery mode. Copy the resulting agent ID. Pair a separate key for each runtime. The machine name is an operator label. Possession of the paired private key authenticates the runtime.

Example stdio MCP configuration (replace the paths and deployment URL):

```json
{
  "mcpServers": {
    "nebula-secrets": {
      "command": "npm",
      "args": ["--prefix", "/absolute/path/to/nebula-secrets", "run", "--silent", "agent"],
      "env": {
        "NEBULA_KEY_FILE": "/absolute/private/path/identity.pk8",
        "NEBULA_AGENT_ID": "registered-agent-id",
        "NEBULA_CONVEX_URL": "https://your-deployment.convex.cloud"
      }
    }
  }
}
```

Call `list_secrets` or `describe_secret`, then `request_secret_access` with a secret ID and a brief non-sensitive reason. The reason appears in the owner's history. Review the agent, environment, field, version and proposed use in the vault. Use `get_request_status` and then `redeem_secret` in the same process, or `cancel_request`. One open request per agent expires after two minutes including redemption. A lost response after redemption requires a new approval.

- **Credential file** gives the runtime one copy of the raw field. The tool returns a private temporary file path. Read it from the consuming program and delete it immediately. The runtime schedules cleanup after 60 seconds and on normal disconnect. Abrupt termination may leave a file behind. Same-account processes can read it. On Windows use a private account with restrictive directory ACLs. Rotate the underlying credential to invalidate copies.
- **Jira issue** requires a trusted runtime. Set `NEBULA_JIRA_EMAIL` for its Atlassian account, select the Jira Cloud hostname when pairing and supply an issue key such as `OPS-42` with the request. This supports API tokens accepted by the site's Basic auth REST endpoint. The runtime reads that issue once, rejects redirects and returns summary, description and status. Treat returned content as untrusted. Run this process and its signing key in an isolated account if the model has shell access. The runtime receives the token, so anyone controlling its code or key could bypass its Jira restrictions.

### Security and lifecycle

Each request authorizes a fresh session signing key and RSA-OAEP recipient. A single-use server challenge binds WebAuthn user verification to the device and immutable request. The browser decrypts locally, seals the selected field with AES-GCM using the request ID as associated data, wraps the data key for the recipient, and signs the assertion and envelope with its registered device key. Convex verifies the proofs and rechecks access, version, device and expiry before release. Atomic redemption removes the encrypted delivery. Revoking the agent blocks future calls. Requests and outcomes remain in the owner's access history. A new passkey cannot replace a registered one on the same browser.

## Validate

```powershell
npm test
npm run lint
npm run build
npx convex dev --once
```

Tests cover authenticated bootstrap, anonymous-call rejection, invitation linking, role enforcement, System Administrator-only configuration, Local-value isolation, shared-environment grants, signed second-browser approval, device envelopes, and revocation.

## Important directories

- `agent/` — local stdio MCP server and credential consumer
- `convex/` — schema, authenticated access controls, provider settings, devices, secrets, attachments, bootstrap, migrations, and audit functions
- `src/lib/crypto.ts` — Web Crypto key management and client-side encryption
- `src/App.tsx` — authenticated application screens and workflows
- `src/index.css` — responsive application styling
- `authentication-workos-implementation-plan.html` — implementation plan

## Deployment

Vercel hosts the Vite frontend, while Convex hosts the backend functions, encrypted records, access-control data, audit events, and encrypted attachments. The included `vercel.json` configures the production build and SPA fallback.

Deploy Convex separately with:

```powershell
npx convex deploy
```

The build command in `vercel.json` runs Convex deployment and injects the matching `VITE_CONVEX_URL` into the Vite build. The equivalent package script is `npm run vercel-build`. Create separate Convex deploy keys and add both as sensitive `CONVEX_DEPLOY_KEY` variables in Vercel, each scoped only to its matching environment. Keep the production key and URL out of Preview. Set `VITE_WORKOS_CLIENT_ID` and `VITE_WORKOS_REDIRECT_URI` for the corresponding frontend. Keep `WORKOS_CLIENT_ID`, `WORKOS_API_KEY`, `NEBULA_ORIGIN` and the bootstrap email on the matching Convex deployment.

### Preview with Nestra-Provision

1. Open the pushed branch checkout. Use `.env.example` as a template for an ignored `.env.local`. Set `CONVEX_DEPLOYMENT` to the intended team's existing dev deployment. Check the team before provisioning, especially if several projects share a name.
2. Rescan the repository in Nestra-Provision and select the existing Vercel project. Use per-branch Convex previews, WorkOS Staging, the local origin `http://localhost:5173` and callback path `/callback`. Enter the Staging API key in Configure. Set `NEBULA_BOOTSTRAP_ADMIN_EMAIL` to the designated tester before first sign-in. Keep production credentials out of preview defaults.
3. Run **Dry run**, check the targets, then **Provision Preview**. This sets the preview deploy key, Convex defaults, WorkOS redirect and CORS settings, and the branch-specific Vercel callback.
4. On the resulting **branch preview deployment** in Convex, set `NEBULA_ORIGIN` to the stable branch URL without a trailing slash. Keep the dev origin on localhost. Use separate preview VAPID keys if testing push. Recheck these settings if the deployment is recreated.
5. Open the branch alias, initialize the test vault, register a passkey and pair a test runtime using that preview's Convex URL. Start with a synthetic credential. Verify approval, single redemption, denial and expiry before using a real service.

## License

Nebula Secrets is available under the [MIT License](LICENSE.txt).

## Disclaimer

Use of Nebula Secrets is entirely at your own risk. To the fullest extent permitted by applicable law, the creators and contributors accept no liability for losses or damages arising from use, misuse, compromise, unavailability, or inability to use the system. See the full [project disclaimer](DISCLAIMER.md).
