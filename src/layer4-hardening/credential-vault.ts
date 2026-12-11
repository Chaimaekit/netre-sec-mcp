const ALLOWED_AUTH_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  'x-api-key',
  'x-goog-api-key',
  'x-auth-token',
]);

export class CredentialVault {
  private readonly vault = new Map<string, Record<string, string>>();

  public storeForOrigin(origin: string, headers: Record<string, string>): void {
    const normalizedOrigin = new URL(origin).origin;
    const existing = this.vault.get(normalizedOrigin) ?? {};
    const updated: Record<string, string> = { ...existing };

    for (const [rawKey, rawValue] of Object.entries(headers)) {
      const lowerKey = rawKey.trim().toLowerCase();
      if (
        ALLOWED_AUTH_HEADERS.has(lowerKey) &&
        rawValue.trim().length > 0 &&
        rawValue !== '[REDACTED]'
      ) {
        updated[lowerKey] = rawValue;
      }
    }

    if (Object.keys(updated).length > 0) {
      this.vault.set(normalizedOrigin, updated);
    }
  }

  public loadExtractedCredentials(
    extracted: Record<string, Record<string, string>>
  ): void {
    for (const [origin, headers] of Object.entries(extracted)) {
      this.storeForOrigin(origin, headers);
    }
    console.error(
      `[layer4:credential-vault] Vaulted credentials for ${this.vault.size} origin(s) (isolated from LLM context).`
    );
  }

  public getAuthHeadersForOrigin(origin: string): Record<string, string> {
    const normalizedOrigin = new URL(origin).origin;
    const stored = this.vault.get(normalizedOrigin);
    if (!stored) {
      return {};
    }
    return { ...stored };
  }

  public hasCredentialsForOrigin(origin: string): boolean {
    const normalizedOrigin = new URL(origin).origin;
    const stored = this.vault.get(normalizedOrigin);
    return stored !== undefined && Object.keys(stored).length > 0;
  }

  public getVaultedOrigins(): string[] {
    return Array.from(this.vault.keys());
  }

  public clear(): void {
    this.vault.clear();
  }
}