import { Suspense, lazy } from "react";
import {
  api,
  type AlertItem,
  type DeviceDetail,
  type DeviceSummary,
  type ExplainPayload,
  type LogFilters,
} from "../api";
import { CommandPalette } from "./CommandPalette";
import { ErrorBoundary } from "./ErrorBoundary";
import type { PaletteAction } from "../lib/commandPalette";
import type { TabKey } from "../lib/dashboardMeta";

const DeviceDetailDrawer = lazy(() =>
  import("./DeviceDetailDrawer").then((m) => ({
    default: m.DeviceDetailDrawer,
  }))
);
const ExplainModal = lazy(() =>
  import("./ExplainModal").then((m) => ({
    default: m.ExplainModal,
  }))
);
const SettingsModal = lazy(() =>
  import("./SettingsModal").then((m) => ({
    default: m.SettingsModal,
  }))
);

interface AppOverlaysProps {
  deviceDetail: DeviceDetail | null;
  onCloseDeviceDetail: () => void;
  onSaveDevice: (
    mac: string,
    patch: {
      custom_name?: string;
      category?: string;
      notes?: string;
      trusted?: boolean;
      can_sleep?: boolean;
    }
  ) => Promise<void>;
  onDeleteDevice: (mac: string) => Promise<void>;
  explainPayload: ExplainPayload | null;
  onSetExplainPayload: (payload: ExplainPayload | null) => void;
  settingsOpen: boolean;
  onCloseSettings: () => void;
  adminAuthEnabled: boolean;
  onSignedOutEverywhere: () => void;
  commandPaletteOpen: boolean;
  onCloseCommandPalette: () => void;
  commandPaletteDevices: DeviceSummary[];
  commandPaletteAlerts: AlertItem[];
  currentTab: TabKey;
  onPaletteAction: (action: PaletteAction) => void;
  onOpenDnsStreamWithFilters: (filters: LogFilters, message?: string) => void;
  toast: string | null;
  notify: (msg: string) => void;
  handleApiError: (err: unknown, prefix: string) => void;
}

export function AppOverlays({
  deviceDetail,
  onCloseDeviceDetail,
  onSaveDevice,
  onDeleteDevice,
  explainPayload,
  onSetExplainPayload,
  settingsOpen,
  onCloseSettings,
  adminAuthEnabled,
  onSignedOutEverywhere,
  commandPaletteOpen,
  onCloseCommandPalette,
  commandPaletteDevices,
  commandPaletteAlerts,
  currentTab,
  onPaletteAction,
  onOpenDnsStreamWithFilters,
  toast,
  notify,
  handleApiError,
}: AppOverlaysProps) {
  return (
    <>
      {deviceDetail && (
        <ErrorBoundary
          sectionName="Device Detail Drawer"
          resetKey={deviceDetail.device.mac}
          compact
          onReset={onCloseDeviceDetail}
        >
          <Suspense fallback={null}>
            <DeviceDetailDrawer
              detail={deviceDetail}
              onClose={onCloseDeviceDetail}
              onSave={onSaveDevice}
              onDelete={onDeleteDevice}
              onExplain={async (mac) => {
                try {
                  onSetExplainPayload(await api.explainDevice(mac));
                } catch (e) {
                  handleApiError(e, "Explain failed");
                }
              }}
              onJumpToLogs={(ip) => {
                onOpenDnsStreamWithFilters({ client_ip: ip });
              }}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      {explainPayload && (
        <ErrorBoundary
          sectionName="Agent Explain Modal"
          resetKey={explainPayload.uri}
          compact
          onReset={() => onSetExplainPayload(null)}
        >
          <Suspense fallback={null}>
            <ExplainModal
              payload={explainPayload}
              onClose={() => onSetExplainPayload(null)}
              onNotify={notify}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      {settingsOpen && (
        <ErrorBoundary
          sectionName="Settings Modal"
          resetKey="open"
          compact
          onReset={onCloseSettings}
        >
          <Suspense fallback={null}>
            <SettingsModal
              open={settingsOpen}
              adminAuthEnabled={adminAuthEnabled}
              onClose={onCloseSettings}
              onSignedOutEverywhere={onSignedOutEverywhere}
              onNotify={notify}
            />
          </Suspense>
        </ErrorBoundary>
      )}

      <ErrorBoundary
        sectionName="Command Palette"
        resetKey={commandPaletteOpen ? "open" : "closed"}
        compact
        onReset={onCloseCommandPalette}
      >
        <CommandPalette
          open={commandPaletteOpen}
          onClose={onCloseCommandPalette}
          devices={commandPaletteDevices}
          alerts={commandPaletteAlerts}
          currentTab={currentTab}
          onAction={onPaletteAction}
        />
      </ErrorBoundary>

      {toast && (
        <div className="fixed bottom-[calc(4.75rem+env(safe-area-inset-bottom))] md:bottom-4 right-4 z-50 px-3.5 py-2 rounded-lg bg-[var(--card)] border border-[var(--primary)] text-xs shadow-lg">
          {toast}
        </div>
      )}
    </>
  );
}
