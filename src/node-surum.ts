// Imported first by every entry point: a clear message instead of a crash on an old Node.
export const ASGARI_NODE = 26;

if (Number(process.versions.node.split(".")[0]) < ASGARI_NODE) {
  console.error(
    `rea-plus needs Node.js ${ASGARI_NODE} or newer; this is ${process.versions.node}. ` +
      "Upgrade from https://nodejs.org, or run the setup script from the latest GitHub release, which installs it.",
  );
  process.exit(1);
}
