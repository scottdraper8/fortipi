import assert from "node:assert/strict";

const providerKeys = ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"] as const;
const applicationKey = "FORTIPI_ADMIN_TOKEN" as const;

function present(key: string): boolean {
  return Object.hasOwn(process.env, key);
}

export function assertExclusiveCredentialBoundary(): void {
  const provider = providerKeys.map(present);
  assert.equal(provider[0], provider[1], "Incomplete Cloudflare provider authority");
  assert.equal(
    provider.every(Boolean) && present(applicationKey),
    false,
    "Provider and application authority must remain separate",
  );
}

export function assertProviderAuthorityOnly(): {
  account: string;
  token: string;
} {
  assert.equal(
    present(applicationKey),
    false,
    "Provider commands must not receive application admin authority",
  );
  const account = process.env.CLOUDFLARE_ACCOUNT_ID;
  const token = process.env.CLOUDFLARE_API_TOKEN;
  assert.ok(account && token, "Cloudflare provider authority required");
  return { account, token };
}

export function assertApplicationAuthorityOnly(): { admin: string } {
  for (const key of providerKeys)
    assert.equal(
      present(key),
      false,
      "Application commands must not receive Cloudflare provider authority",
    );
  const admin = process.env.FORTIPI_ADMIN_TOKEN;
  assert.ok(admin && admin.length >= 32, "Application admin authority required");
  return { admin };
}

export function assertTokenFreeAuthority(): void {
  for (const key of [...providerKeys, applicationKey])
    assert.equal(present(key), false, "Token-free command received deployment authority");
}
