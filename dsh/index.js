/**
 * DSH Host plugin entry for FRPDeck (lightweight attach-first architecture).
 *
 * - Zero startup overhead: does NOT spawn child processes when DSH boots.
 * - Connects to the independent local `frpdeck serve` background service
 *   (default http://127.0.0.1:17500, override via FRPDECK_URL) with automatic
 *   server-side API token auth, and never kills it when DSH reloads or exits.
 * - Agent tools (`frpdeck_status`, `frpdeck_client_control`) are OFF by default
 *   to keep Agent tool count minimal, and can be hot-toggled inside the plugin
 *   detail UI without restarting DSH.
 */
import { FrpdeckBridge } from './lib/bridge.js';
import { createFrpdeckToolsController } from './lib/tools.js';

export const name = 'dsh-frpdeck';
export const inject = ['webServer', 'tools'];

export function apply(ctx, config) {
  const bridge = new FrpdeckBridge(ctx, {
    defaultExposeAgentTools: Boolean(config?.exposeAgentTools),
  });
  const toolsController = createFrpdeckToolsController(ctx, bridge);
  bridge.attachToolsController(toolsController);
  bridge.start();
  ctx.effect(() => () => {
    toolsController.dispose();
    bridge.dispose();
  });
}
