import { useState, useEffect } from "react";
import {
  useAction,
  useConvex,
  useMutation,
  usePaginatedQuery,
  useQuery,
} from "convex/react";
import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";
import { Bell, Bot, Fingerprint, Plus } from "lucide-react";
import { api } from "../convex/_generated/api";
import type { Doc, Id } from "../convex/_generated/dataModel";
import type { SharedEnvironment } from "../convex/validators";
import {
  getDeviceKey,
  unwrapEnvironmentKey,
  secretAad,
  decryptPayload,
  type Environment,
  type SecretPayload,
} from "./lib/crypto";
import {
  approvalBytes,
  encode64,
  sealField,
  signatureAlgorithm,
  type Delivery,
} from "./lib/agentProtocol";
import { subscribeForPush } from "./lib/agentPush";
import "./agentAccess.css";

type RequestRow = Omit<Doc<"agentRequests">, "delivery">;
type DeviceId = Id<"devices">;
const displayTime = (time: number) => new Date(time).toLocaleString();
function agentField(payload: SecretPayload, field: string) {
  switch (field) {
    case "password":
      return payload.password;
    case "apiKey":
      return payload.apiKey;
    case "licenseKey":
      return payload.licenseKey;
    case "webhookSecret":
      return payload.webhookSecret;
  }
}

function usePreparePasskey(deviceId: DeviceId) {
  const convex = useConvex();
  const begin = useAction(api.agentPasskeys.begin);
  const finish = useAction(api.agentPasskeys.finish);
  return async (request?: RequestRow) => {
    const device = await getDeviceKey(deviceId);
    if (!device) throw Error("This browser needs its registered signing key.");
    const target = { deviceId, requestId: request?._id };
    let delivery: Delivery | undefined;
    if (request) {
      const environment = request.environment;
      const [envelope, row] = await Promise.all([
        convex.query(api.access.getKeyEnvelope, { environment, deviceId }),
        convex.query(api.agentDevices.payload, {
          deviceId,
          requestId: request._id,
        }),
      ]);
      if (!envelope) throw Error("This device cannot unlock the environment.");
      const key = await unwrapEnvironmentKey(deviceId, envelope.wrappedKey);
      const payload = await decryptPayload<SecretPayload>(
        row.payload,
        key,
        secretAad({
          cryptoId: row.cryptoId,
          environment,
          owner: "shared",
          type: row.type,
          version: request.version,
        }),
      );
      const value = agentField(payload, request.field);
      if (!value)
        throw Error("This credential has no value for the requested field.");
      delivery = await sealField(request._id, request.recipient, value);
    }
    const options = JSON.parse(await begin(target)) as
      | PublicKeyCredentialCreationOptionsJSON
      | PublicKeyCredentialRequestOptionsJSON;
    // Start WebAuthn synchronously from the second click, including on older Safari.
    return async () => {
      const response = JSON.stringify(
        request
          ? await startAuthentication({ optionsJSON: options })
          : await startRegistration({
              optionsJSON: options as PublicKeyCredentialCreationOptionsJSON,
            }),
      );
      const signature = encode64(
        await crypto.subtle.sign(
          signatureAlgorithm,
          device.signingPrivateKey,
          approvalBytes(deviceId, options.challenge, response, delivery),
        ),
      );
      await finish({ ...target, response, delivery, signature });
    };
  };
}

function PairAgent({
  environments,
  onClose,
}: {
  environments: Environment[];
  onClose: () => void;
}) {
  const projects = useQuery(api.projects.list, {});
  const register = useMutation(api.agents.register);
  const [projectId, setProjectId] = useState("");
  const [environment, setEnvironment] = useState<SharedEnvironment>();
  const [jira, setJira] = useState(false);
  const [all, setAll] = useState(false);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const choices = usePaginatedQuery(
    api.agents.selectable,
    projectId && environment && !all
      ? { projectId: projectId as Id<"projects">, environment, jira }
      : "skip",
    { initialNumItems: 15 },
  );
  async function submit(form: HTMLFormElement) {
    const data = new FormData(form);
    const text = (name: string) => {
      const value = data.get(name);
      return typeof value === "string" ? value.trim() : "";
    };
    const secretIds = all
      ? []
      : data.getAll("secret").map((id) => id as Id<"secretDefinitions">);
    if (!environment || (!all && !secretIds.length)) {
      setError("Choose at least one credential.");
      return;
    }
    setSaving(true);
    try {
      await register({
        label: text("label"),
        machine: text("machine"),
        projectId: projectId as Id<"projects">,
        environment,
        secretIds,
        signingKey: text("key"),
        jiraSite: jira ? text("site").toLowerCase() : undefined,
      });
      onClose();
    } catch {
      setError(
        "Check the public key, project, environment and selected credentials.",
      );
    } finally {
      setSaving(false);
    }
  }
  return (
    <form
      className="panel device-card secret-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(e.currentTarget);
      }}
    >
      <h2>Register an agent</h2>
      <div className="form-grid two">
        <label>
          Agent name
          <input required name="label" maxLength={60} placeholder="Codex" />
        </label>
        <label>
          Machine
          <input
            required
            name="machine"
            maxLength={80}
            placeholder="macbotic"
          />
        </label>
        <label className="wide">
          Public signing key
          <input
            required
            name="key"
            autoComplete="off"
            placeholder="Paste the public key from npm run agent -- init"
          />
        </label>
        <label>
          Project
          <select
            required
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
          >
            <option value="">Choose project</option>
            {projects?.map((p) => (
              <option key={p._id} value={p._id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Environment
          <select
            required
            value={environment ?? ""}
            onChange={(e) =>
              setEnvironment(e.target.value as SharedEnvironment)
            }
          >
            <option value="">Choose environment</option>
            {environments
              .filter((e) => e !== "local")
              .map((e) => (
                <option key={e}>{e}</option>
              ))}
          </select>
        </label>
        <label>
          Delivery
          <select
            value={jira ? "jira" : "file"}
            onChange={(e) => setJira(e.target.value === "jira")}
          >
            <option value="file">One-time credential file</option>
            <option value="jira">Jira issue via trusted runtime</option>
          </select>
        </label>
        {jira && (
          <label>
            Jira Cloud host
            <input name="site" required placeholder="team.atlassian.net" />
          </label>
        )}
      </div>
      {projectId && environment && (
        <fieldset className="agent-selection">
          <legend>Discoverable credentials</legend>
          <label>
            <input
              type="checkbox"
              checked={all}
              onChange={(e) => setAll(e.target.checked)}
            />{" "}
            All supported credentials, including future additions
          </label>
          {!all && (
            <div key={projectId + environment + jira}>
              {!choices.results.length && (
                <p>
                  {choices.status === "Exhausted"
                    ? "No matching values in this environment."
                    : "Select from this project’s available values."}
                </p>
              )}
              {choices.results.map((d) => (
                <label key={d._id}>
                  <input type="checkbox" name="secret" value={d._id} />
                  {d.name} · {d.type}
                </label>
              ))}
              {choices.status === "CanLoadMore" && (
                <button
                  className="button small"
                  type="button"
                  onClick={() => choices.loadMore(15)}
                >
                  More credentials
                </button>
              )}
            </div>
          )}
        </fieldset>
      )}
      {error && (
        <div role="alert" className="notice error">
          {error}
        </div>
      )}
      <div className="agent-actions">
        <button className="button primary" disabled={saving}>
          Register
        </button>
        <button className="button" type="button" onClick={onClose}>
          Cancel
        </button>
      </div>
    </form>
  );
}

export function AgentAccess({
  deviceId,
  queue,
  environments,
}: {
  deviceId: DeviceId;
  queue: ReturnType<typeof usePaginatedQuery<typeof api.agents.pending>>;
  environments: Environment[];
}) {
  const pending = queue.results;
  const settings = useQuery(api.agentDevices.settings, { deviceId });
  const agents = usePaginatedQuery(
    api.agents.mine,
    {},
    { initialNumItems: 12 },
  );
  const projects = useQuery(api.projects.list, {});
  const history = usePaginatedQuery(
    api.agents.history,
    {},
    { initialNumItems: 20 },
  );
  const prepare = usePreparePasskey(deviceId);
  // The server allows one outstanding challenge per device.
  const [ready, setReady] = useState<{
    requestId?: RequestRow["_id"];
    expiresAt: number;
    confirm: () => Promise<void>;
  }>();
  useEffect(() => {
    if (!ready) return;
    const removed =
      ready.requestId && !pending.some((row) => row._id === ready.requestId);
    const delay = removed ? 0 : ready.expiresAt - Date.now();
    const timer = setTimeout(() => setReady(undefined), Math.max(0, delay));
    return () => clearTimeout(timer);
  }, [ready, pending]);
  const notifications = useMutation(api.agentDevices.notifications);
  const revoke = useMutation(api.agents.revoke);
  const deny = useMutation(api.agents.deny);
  const [pair, setPair] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!pending.length) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [pending.length]);
  async function run(task: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await task();
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Unable to complete the request.",
      );
    } finally {
      setBusy(false);
    }
  }
  function passkey(request?: RequestRow) {
    setReady(undefined);
    if (
      ready &&
      ready.requestId === request?._id &&
      ready.expiresAt > Date.now()
    ) {
      void run(ready.confirm);
    } else {
      void run(async () => {
        const expiresAt = request?.expiresAt ?? Date.now() + 75000;
        const confirm = await prepare(request);
        setReady({ requestId: request?._id, expiresAt, confirm });
      });
    }
  }
  async function togglePush() {
    if (settings?.notifications) {
      await notifications({ deviceId, subscription: null });
      return;
    }
    if (
      !settings?.pushKey ||
      !("serviceWorker" in navigator) ||
      !("PushManager" in window)
    )
      throw Error("Web Push is unavailable in this browser.");
    if ((await Notification.requestPermission()) !== "granted")
      throw Error("Enable notifications in browser settings.");
    await navigator.serviceWorker.register("/agent-notifications.js");
    const worker = await navigator.serviceWorker.ready;
    const sub = await subscribeForPush(worker.pushManager, settings.pushKey);
    const { keys } = sub.toJSON();
    if (!keys) throw Error("Subscription unavailable.");
    await notifications({
      deviceId,
      subscription: {
        endpoint: sub.endpoint,
        p256dh: keys.p256dh,
        auth: keys.auth,
      },
    });
  }
  const configured = settings?.origin === window.location.origin;
  return (
    <div className="agent-access">
      <div className="page-actions">
        <div>
          <h1>Agent access</h1>
          <p>
            Review requests and manage which credentials each agent can
            discover.
          </p>
        </div>
        <div className="agent-actions">
          {settings && !settings.enrolled && (
            <button
              className="button"
              disabled={busy || !configured}
              onClick={() => passkey()}
            >
              <Fingerprint size={16} />
              {ready && !ready.requestId
                ? "Confirm registration"
                : "Register passkey"}
            </button>
          )}
          {settings?.enrolled && settings.pushKey && (
            <button
              className="button"
              disabled={busy}
              onClick={() => void run(togglePush)}
            >
              <Bell size={16} />
              {settings.notifications
                ? "Disable notifications"
                : "Enable notifications"}
            </button>
          )}
          <button
            className="button primary"
            onClick={() => setPair(true)}
            disabled={pair}
          >
            <Plus size={16} />
            Register agent
          </button>
        </div>
      </div>
      {settings && !configured && (
        <div className="notice warning">
          Set NEBULA_ORIGIN in Convex to this vault’s trusted origin to enable
          passkeys.
        </div>
      )}
      {error && (
        <div role="alert" className="notice error">
          {error}
        </div>
      )}
      {pair && (
        <PairAgent environments={environments} onClose={() => setPair(false)} />
      )}
      <section className="device-section">
        <div className="section-title-row">
          <h2>Pending requests</h2>
          <span className="count-badge">
            {queue.status === "LoadingFirstPage" ? "…" : pending.length}
            {queue.status !== "LoadingFirstPage" &&
              queue.status !== "Exhausted" &&
              "+"}
          </span>
        </div>
        {!pending.length && (
          <p role="status">
            {queue.status === "LoadingFirstPage"
              ? "Loading requests…"
              : "No requests awaiting approval."}
          </p>
        )}
        <div className="device-grid">
          {pending.map((r) => (
            <article className="panel device-card pending" key={r._id}>
              <div>
                <span className="eyebrow">
                  {r.project} · {r.environment}
                </span>
                <h3>
                  {r.name} · {r.field} · v{r.version}
                </h3>
                <p>
                  {r.label} on {r.machine} · <code>{r.agentId}</code>
                </p>
              </div>
              <p>
                <strong>Agent’s reason</strong>
                <br />
                <bdi>{r.reason}</bdi>
              </p>
              <p>
                {r.jiraSite
                  ? "Send token to the paired Jira runtime to read " +
                    r.issue +
                    " on " +
                    r.jiraSite
                  : "Release the raw field once. The agent can retain or reuse it."}
              </p>
              <small>
                Expires in{" "}
                {Math.max(
                  0,
                  Math.ceil(
                    (r.expiresAt - Math.max(now, r._creationTime)) / 1000,
                  ),
                )}
                s
              </small>
              <div className="agent-actions">
                <button
                  className="button primary"
                  disabled={
                    busy ||
                    !configured ||
                    !settings?.enrolled ||
                    now >= r.expiresAt
                  }
                  onClick={() => passkey(r)}
                >
                  <Fingerprint size={16} />
                  {ready?.requestId === r._id
                    ? "Approve with passkey"
                    : "Prepare approval"}
                </button>
                <button
                  className="button"
                  disabled={busy}
                  onClick={() => void run(() => deny({ id: r._id }))}
                >
                  Deny
                </button>
              </div>
            </article>
          ))}
        </div>
        {queue.status === "CanLoadMore" && (
          <button className="button" onClick={() => queue.loadMore(50)}>
            More pending requests
          </button>
        )}
      </section>
      <section className="device-section">
        <div className="section-title-row">
          <h2>Registered agents</h2>
        </div>
        {!agents.results.length && (
          <p>
            Generate a public key with <code>npm run agent -- init</code> to
            pair your first agent.
          </p>
        )}
        <div className="device-grid">
          {agents.results.map((a) => (
            <article className="panel device-card" key={a._id}>
              <div className="device-card-heading">
                <Bot />
                <div>
                  <h3>{a.label}</h3>
                  <p>{a.machine}</p>
                </div>
                {a.revokedAt ? (
                  <small>Revoked</small>
                ) : (
                  <button
                    className="button small"
                    disabled={busy}
                    onClick={() => {
                      if (confirm("Revoke this agent and any open request?"))
                        void run(() => revoke({ id: a._id }));
                    }}
                  >
                    Revoke
                  </button>
                )}
              </div>
              <p>
                {projects?.find((p) => p._id === a.projectId)?.name ??
                  "Archived project"}{" "}
                · {a.environment} ·{" "}
                {a.secretIds.length
                  ? a.secretIds.length + " selected"
                  : "All supported credentials"}
                <br />
                {a.jiraSite ?? "Credential file"}
              </p>
              <label>
                Agent ID
                <input
                  readOnly
                  value={a._id}
                  onFocus={(e) => e.currentTarget.select()}
                />
              </label>
            </article>
          ))}
        </div>
        {agents.status === "CanLoadMore" && (
          <button className="button" onClick={() => agents.loadMore(12)}>
            More agents
          </button>
        )}
      </section>
      <section className="device-section">
        <div className="section-title-row">
          <h2>Access history</h2>
        </div>
        {!history.results.length && <p>Requests will appear here.</p>}
        {history.results.map((r) => (
          <details className="panel agent-log" key={r._id}>
            <summary>
              {displayTime(r._creationTime)} · {r.label} · {r.name} ·{" "}
              <strong>{r.state}</strong>
            </summary>
            <p>
              {r.machine} · {r.project} · {r.environment} · {r.field} v
              {r.version} · {r.issue ?? "Credential file"}
            </p>
            <p>
              Agent <code>{r.agentId}</code> · Request <code>{r._id}</code>
            </p>
            <p>
              <bdi>{r.reason}</bdi>
            </p>
            {r.decidedAt && (
              <p>
                Decision {displayTime(r.decidedAt)}{" "}
                {r.deviceId && "· device " + r.deviceId}
              </p>
            )}
            {r.closedAt && <p>Closed {displayTime(r.closedAt)}</p>}
            {r.redeemedAt && <p>Redeemed {displayTime(r.redeemedAt)}</p>}
            {r.state === "approved" && (
              <button
                className="button"
                disabled={busy}
                onClick={() => void run(() => deny({ id: r._id }))}
              >
                Revoke grant
              </button>
            )}
          </details>
        ))}
        {history.status === "CanLoadMore" && (
          <button className="button" onClick={() => history.loadMore(20)}>
            Older requests
          </button>
        )}
      </section>
    </div>
  );
}
