import { openAdminPanel } from './admin/panel.js';
import { openPasswordModal } from './login/password-modal.js';
import { type ClientCordisContextLike } from './ui/mode-switcher.js';
import { openWorkspaceDrawer } from './workspace/drawer.js';
export declare const name = "dsh-plugin-multiuser-client";
export declare function apply(ctx?: ClientCordisContextLike): void;
export declare const inject: readonly string[];
declare const _default: {
    name: string;
    inject: readonly string[];
    apply: typeof apply;
};
export default _default;
export { openAdminPanel, openPasswordModal, openWorkspaceDrawer };
