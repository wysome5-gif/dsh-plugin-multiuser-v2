export declare function showFloatingToast(message: string, tone?: 'danger' | 'warning'): void;
/**
 * Capture-phase global browser upload size guard enforcing `< maxUploadBytes`
 * (default `< 45 MB`) across ALL modes and ALL roles (both regular users and admins).
 */
export declare function mountUploadSizeLimitGuard(maxUploadBytes: number): () => void;
