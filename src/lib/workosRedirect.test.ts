import { describe, expect, test } from "vitest";
import { resolveWorkosRedirect } from "./workosRedirect";

const current = "http://localhost:5173";
const legacy = "http://127.0.0.1:5173";
const hosted = "https://vault.example.test/callback";

describe("WorkOS callback selection", () => {
  test.each([current, legacy])(
    "returns to the enrolled origin %s",
    (origin) => {
      for (const configured of [current, legacy]) {
        expect(
          resolveWorkosRedirect(configured + "/callback", origin, true),
        ).toBe(origin + "/callback");
      }
    },
  );

  test("keeps explicit callbacks and missing configuration unchanged", () => {
    for (const configured of [hosted, current + "/custom", undefined, ""]) {
      expect(resolveWorkosRedirect(configured, legacy, true)).toBe(configured);
    }
  });

  test("only switches between the two registered origins in development", () => {
    const configured = current + "/callback";
    expect(resolveWorkosRedirect(configured, legacy, false)).toBe(configured);
    for (const origin of [
      "http://localhost:5174",
      "https://localhost:5173",
      "http://localhost.example.test:5173",
    ]) {
      expect(resolveWorkosRedirect(configured, origin, true)).toBe(configured);
    }
  });
});
