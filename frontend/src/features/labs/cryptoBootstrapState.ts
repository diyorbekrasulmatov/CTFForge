type Retry = () => Promise<void>;

export interface CryptoBootstrapStatus {
  loading: boolean;
  retry: Retry | null;
}

export const idleCryptoBootstrapStatus: CryptoBootstrapStatus = { loading: false, retry: null };

// Each resource owns its request lifetime. A retry reuses the exact failed operation,
// including the search, archive filter and offset of a failed page.
export class CryptoBootstrapRequest {
  private generation = 0;

  constructor(private readonly publish: (status: CryptoBootstrapStatus) => void) {}

  invalidate(): void {
    this.generation++;
  }

  clear(): void {
    this.invalidate();
    this.publish(idleCryptoBootstrapStatus);
  }

  run<T>(load: () => Promise<T>, commit: (value: T) => void): Promise<void> {
    const attempt = async (pendingRetry: Retry | null): Promise<void> => {
      const id = ++this.generation;
      this.publish({ loading: true, retry: pendingRetry });
      let value: T;
      try {
        value = await load();
      } catch {
        if (id !== this.generation) return;
        const retry = async () => {
          if (id === this.generation) await attempt(retry);
        };
        this.publish({ loading: false, retry });
        return;
      }
      if (id !== this.generation) return;
      commit(value);
      this.publish(idleCryptoBootstrapStatus);
    };
    return attempt(null);
  }
}
