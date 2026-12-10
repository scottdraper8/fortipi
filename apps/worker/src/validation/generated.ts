import {
  contractByName,
  contractByQualifiedName,
  customValidators,
  type GeneratedValidator,
} from "../../.generated/registry.js";

export function contractValidator(name: string): GeneratedValidator | undefined {
  return Object.hasOwn(contractByName, name) ? contractByName[name] : undefined;
}

export function qualifiedContractValidator(
  schema: string,
  name: string,
): GeneratedValidator | undefined {
  const qualified = `${schema}/${name}`;
  return Object.hasOwn(contractByQualifiedName, qualified)
    ? contractByQualifiedName[qualified]
    : undefined;
}

export const generatedValidators = customValidators;
