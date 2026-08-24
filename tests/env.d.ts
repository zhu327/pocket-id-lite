import type { AuthDO } from '../src/do/auth-do';

declare global {
  namespace Cloudflare {
    interface Env {
      AUTH: import('cloudflare:workers').DurableObjectNamespace<AuthDO>;
      BOOTSTRAP_SECRET?: string;
      ISSUER?: string;
      APP_NAME?: string;
    }
  }
}

export {};
