// Vitest options for `ng test` (angular.json "runnerConfig").
//
// fsModuleCache is off: Vitest keys each cached module by the file it reads
// from disk, but the Angular builder runs an in-memory bundle with the spec's
// imports inlined. A change to an imported file left the key unchanged, so a
// stale bundle was served and results flipped between runs
// (docs/DECISIONS.md, "Unit tests: no Vitest module cache").
export default {
  test: {
    fsModuleCache: false,
  },
};
