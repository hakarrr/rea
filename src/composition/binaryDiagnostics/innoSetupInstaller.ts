import { InnoSetupInstallerService } from "../../application/binaryDiagnostics/InnoSetupInstallerService.js";
import { InnoSetupInstallerProvider } from "../../native/pe/InnoSetupInstallerProvider.js";

/** Portable Inno Setup installer inspection with no engine and no installer execution. */
export const createInnoSetupInstallerService = (): InnoSetupInstallerService =>
  new InnoSetupInstallerService(new InnoSetupInstallerProvider());
