import type { SysdiagnoseBundlePort } from "../ports/sysdiagnose/SysdiagnoseBundlePort.js";
import { SysdiagnoseBundleService } from "../application/sysdiagnose/SysdiagnoseBundleService.js";
import { SysdiagnoseBundleProvider } from "../sysdiagnose/SysdiagnoseBundleProvider.js";

/** Compose read-only sysdiagnose archive inventory without extraction or a device. */
export const createSysdiagnoseBundleService = (): SysdiagnoseBundleService => {
  const provider: SysdiagnoseBundlePort = new SysdiagnoseBundleProvider();
  return new SysdiagnoseBundleService(provider);
};
