import { InstallShieldHeaderService } from "../../application/binaryDiagnostics/InstallShieldHeaderService.js";
import { InstallShieldHeaderProvider } from "../../native/installshield/InstallShieldHeaderProvider.js";

/** Portable InstallShield header inspection with no engine and no installer execution. */
export const createInstallShieldHeaderService =
  (): InstallShieldHeaderService =>
    new InstallShieldHeaderService(new InstallShieldHeaderProvider());
