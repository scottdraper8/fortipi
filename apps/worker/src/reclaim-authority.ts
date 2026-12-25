import { canonicalJson } from "fortipi-contract";
import type * as D from "./boundary/dto.js";

const domain = "fortipi:failed-workspace-reclaim-authority:v1\n";
const encoder = new TextEncoder();

type UnsignedFailedWorkspaceReclaimAuthority = Omit<
  D.FailedWorkspaceReclaimAuthority,
  "authorizationMac"
>;

function canonicalPayload(
  authority: UnsignedFailedWorkspaceReclaimAuthority | D.FailedWorkspaceReclaimAuthority,
): string {
  return `${domain}${canonicalJson({
    kind: authority.kind,
    authorityDigest: authority.authorityDigest,
    deploymentId: authority.deploymentId,
    reclaimRequestId: authority.reclaimRequestId,
    principalId: authority.principalId,
    workspaceId: authority.workspaceId,
    requestKey: authority.requestKey,
    createRequestDigest: authority.createRequestDigest,
    applicationDigest: authority.applicationDigest,
    deadline: authority.deadline,
  })}`;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function decodedMac(value: string): { bytes: Uint8Array; valid: number } {
  const bytes = new Uint8Array(32);
  let valid = value.length === 64 ? 1 : 0;
  for (let index = 0; index < bytes.length; index += 1) {
    const pair = value.slice(index * 2, index * 2 + 2);
    const parsed = Number.parseInt(pair, 16);
    const pairValid = pair.length === 2 && /^[a-f0-9]{2}$/.test(pair) ? 1 : 0;
    valid &= pairValid;
    bytes[index] = Number.isNaN(parsed) ? 0 : parsed;
  }
  return { bytes, valid };
}

export async function failedWorkspaceReclaimAuthorizationMac(
  keyMaterial: string,
  authority: UnsignedFailedWorkspaceReclaimAuthority,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(keyMaterial),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(canonicalPayload(authority)),
  );
  return hex(new Uint8Array(signature));
}

export async function verifyFailedWorkspaceReclaimAuthorization(
  keyMaterial: string,
  authority: D.FailedWorkspaceReclaimAuthority,
): Promise<boolean> {
  const expected = decodedMac(await failedWorkspaceReclaimAuthorizationMac(keyMaterial, authority));
  const actual = decodedMac(authority.authorizationMac);
  let difference = 0;
  for (let index = 0; index < expected.bytes.length; index += 1)
    difference |= (expected.bytes[index] ?? 0) ^ (actual.bytes[index] ?? 0);
  return difference === 0 && expected.valid === 1 && actual.valid === 1;
}
