export const finalCutoverConfirmationSuffix = "final-v0.1-control-cutover";

export function releaseOperationConfirmation(
  operation: string,
  versionTag: string,
  source: string,
  scope: string,
): string {
  const base = `${operation} ${versionTag} ${source} ${scope}`;
  return operation === "deploy" ? `${base} ${finalCutoverConfirmationSuffix}` : base;
}
