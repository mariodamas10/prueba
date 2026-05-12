import type { UUID } from "./common";

export type PlatformType = "linux_embedded" | "bare_metal" | "rtos" | "firmware_like" | "other" | string;

export interface ProjectRead {
  id: UUID;
  name: string;
  repo_url: string | null;
  language: string;
  platform_type: PlatformType;
  description: string | null;
  created_at: string;
  updated_at: string;
}

