import type { ComponentRole } from "../../../types/api";

export const componentRoleOptions: Array<{ value: ComponentRole; label: string }> = [
  { value: "product_dependency", label: "Directa" },
  { value: "optional_dependency", label: "Opcional" },
  { value: "dev_dependency", label: "Desarrollo" },
  { value: "transitive_dependency", label: "Transitiva" },
  { value: "runtime_dependency", label: "Runtime" },
  { value: "build_tool", label: "Build tool" },
  { value: "sca_validation_fixture", label: "Fixture SCA" },
  { value: "unknown", label: "Desconocida" },
];

const componentRoleLabels = componentRoleOptions.reduce<Record<ComponentRole, string>>((acc, option) => {
  acc[option.value] = option.label;
  return acc;
}, {} as Record<ComponentRole, string>);

export function componentRoleLabel(role: string): string | undefined {
  return componentRoleLabels[role as ComponentRole];
}
