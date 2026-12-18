const localOrigins = ["http://localhost:5173", "http://127.0.0.1:5173"];

export function resolveWorkosRedirect(
  configured: string | undefined,
  origin: string,
  development: boolean,
) {
  // The enrolled browser keys belong to the origin where sign-in began.
  if (
    development &&
    localOrigins.includes(origin) &&
    localOrigins.some((local) => configured === local + "/callback")
  ) {
    return origin + "/callback";
  }
  return configured;
}

export function currentWorkosRedirect() {
  return resolveWorkosRedirect(
    import.meta.env.VITE_WORKOS_REDIRECT_URI,
    window.location.origin,
    import.meta.env.DEV,
  );
}
