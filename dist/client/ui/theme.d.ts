/**
 * Adaptive Light/Dark Enterprise Design System & DOM Helpers for DSH Multi-User Client UI.
 * All classes are prefixed with `dsh-mu-` to guarantee zero collision with host DSH styles.
 */
export declare function ensureDesignSystemStyles(): void;
export declare function apiJson<T>(url: string, init?: RequestInit): Promise<T>;
export declare function el<K extends keyof HTMLElementTagNameMap>(tag: K, options?: {
    className?: string;
    style?: string;
    text?: string;
    title?: string;
}): HTMLElementTagNameMap[K];
export type BadgeTone = 'neutral' | 'primary' | 'success' | 'warning' | 'danger';
export declare function makeBadge(text: string, tone?: BadgeTone): HTMLSpanElement;
export declare function makeBtn(label: string, variant?: 'default' | 'primary' | 'danger', small?: boolean): HTMLButtonElement;
export declare function formatBytes(bytes: number): string;
export declare function formatTokens(n: number): string;
export declare function formatDateTime(ts: number | null | undefined): string;
