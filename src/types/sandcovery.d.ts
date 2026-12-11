declare module 'sandcovery' {
  export interface SandcoveryClientOptions {
    apiKey?: string;
    baseUrl?: string;
  }

  export interface CreateSandboxRequest {
    slug?: string;
    slugs?: string[];
    ttl_seconds?: number;
    idle_timeout_seconds?: number;
    disk_mib?: number;
    os?: 'linux' | 'windows' | 'macos';
    image?: string;
    region?: string;
    env?: Record<string, string>;
  }

  export interface SandboxInfo {
    id: string;
    slug?: string;
    status?: string;
    provider?: string;
    [key: string]: unknown;
  }

  export interface ExecSandboxRequest {
    command: string;
    timeout_seconds?: number;
    cwd?: string;
    env?: Record<string, string>;
  }

  export interface ExecSandboxResponse {
    exit_code: number;
    stdout: string;
    stderr: string;
  }

  export class Sandcovery {
    constructor(options?: SandcoveryClientOptions);
    sandboxes: {
      create(params?: CreateSandboxRequest): Promise<SandboxInfo>;
      exec(sandboxId: string, params: ExecSandboxRequest): Promise<ExecSandboxResponse>;
      destroy(sandboxId: string): Promise<void>;
    };
  }
}