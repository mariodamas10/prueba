import type { ComponentRead } from "../../../types/api";

export interface SbomMockEnrichment {
  license: string;
  provider: string;
  modules: string[];
  dependencyDepth: number;
  introducedAt: string;
  updatedAt: string;
}

const componentMetadata: Record<string, SbomMockEnrichment> = {
  openssl: {
    license: "OpenSSL - Apache-2.0",
    provider: "OpenSSL Project",
    modules: ["net", "session", "crypto", "telemetry"],
    dependencyDepth: 0,
    introducedAt: "2024-11-08",
    updatedAt: "2025-03-14",
  },
  zlib: {
    license: "Zlib",
    provider: "G. Roelofs",
    modules: ["compression", "broker"],
    dependencyDepth: 0,
    introducedAt: "2024-11-08",
    updatedAt: "2025-02-03",
  },
  busybox: {
    license: "GPL-2.0",
    provider: "BusyBox",
    modules: ["firmware", "runtime"],
    dependencyDepth: 1,
    introducedAt: "2024-11-08",
    updatedAt: "2025-01-27",
  },
  libcurl: {
    license: "MIT",
    provider: "Daniel Stenberg",
    modules: ["http", "telemetry", "updates"],
    dependencyDepth: 0,
    introducedAt: "2024-11-08",
    updatedAt: "2025-03-02",
  },
  libexpat: {
    license: "MIT",
    provider: "libexpat dev",
    modules: ["xml", "config"],
    dependencyDepth: 2,
    introducedAt: "2024-11-12",
    updatedAt: "2025-01-30",
  },
  mbedtls: {
    license: "Apache-2.0",
    provider: "ARM",
    modules: ["crypto", "optional tls"],
    dependencyDepth: 0,
    introducedAt: "2024-12-01",
    updatedAt: "2025-02-21",
  },
  libxml2: {
    license: "MIT",
    provider: "GNOME",
    modules: ["xml", "parser"],
    dependencyDepth: 2,
    introducedAt: "2024-11-21",
    updatedAt: "2025-01-18",
  },
};

export function getMockSbomEnrichment(component: ComponentRead): SbomMockEnrichment {
  return componentMetadata[component.name.toLowerCase()] || {
    license: "Pendiente",
    provider: "Proveedor no declarado",
    modules: component.included_in_runtime_artifact ? ["runtime"] : ["build"],
    dependencyDepth: component.component_role === "transitive_dependency" ? 1 : 0,
    introducedAt: "-",
    updatedAt: "-",
  };
}
