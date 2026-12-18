declare module "virtual:review-data" {
  export const extensions: (import("../src/api/schema").BrowserExtensionBuild & { href: string | null })[];
  const fixtures: import("../demo/seed").DemoState["fixtures"];
  export default fixtures;
}
