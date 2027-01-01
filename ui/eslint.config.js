import js from "@eslint/js";
import pluginQuery from "@tanstack/eslint-plugin-query";
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

// Text from outside core is rendered only as React text (core.md §12): these patterns are
// errors everywhere, so the rule can't be broken by accident.
const htmlSinks = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: "Never render HTML: outside text is shown as React text only (core.md §12).",
  },
  {
    selector: "AssignmentExpression > MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
    message: "Never assign innerHTML/outerHTML (core.md §12).",
  },
  {
    selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|write|writeln)$/]",
    message: "Never write HTML strings into the document (core.md §12).",
  },
  {
    selector: "CallExpression[callee.name='eval'], NewExpression[callee.name='Function']",
    message: "No eval: the CSP forbids it (core.md §12).",
  },
];

const safetyBans = [
  {
    selector:
      "TSAsExpression[expression.type='CallExpression'][expression.callee.object.name='JSON'][expression.callee.property.name='parse']:not([typeAnnotation.type='TSUnknownKeyword'])",
    message: "Validate parsed JSON at runtime instead of asserting its type directly (narrow from unknown).",
  },
  {
    selector: "BinaryExpression[operator='in'][left.type!='Literal']",
    message:
      "Avoid dynamic 'key in obj' checks (they match Object.prototype keys like 'toString' and 'constructor'); use Object.hasOwn() or a Map/Set.",
  },
];

const compositionBan = [
  {
    selector: "MemberExpression[property.name='isComposing']",
    message:
      "Use isComposingKey (console/keyboard.ts): WebKit can send the Enter that ends a composition with isComposing false and key code 229.",
  },
];

// Live pages use the shared component for these, so that they look and behave the same everywhere.
const sharedParts = [
  {
    selector: "JSXAttribute[name.name='className'][value.value='row-link']",
    message: "Use ListRow (src/live/list-page.tsx).",
  },
  {
    selector: "JSXAttribute[name.name='className'][value.value='live-pager']",
    message: "Use ListPage (src/live/list-page.tsx), or CursorPagination (console/table.tsx) in an inspector.",
  },
  {
    selector: "JSXOpeningElement[name.name='span'] > JSXAttribute[name.name='className'][value.value='field-error']",
    message: "Use Field with its error, or FieldError (src/live/field-error.tsx).",
  },
  {
    selector: "ImportSpecifier[imported.name='ArrowUpRight']",
    message: "Use HeaderLink (console/primitives.tsx) for a link to another page.",
  },
];

export default tseslint.config(
  { ignores: ["dist", "dist-demo", "dist-old-demo", "node_modules", "src/api/schema.d.ts", "coverage"] },
  {
    files: ["src/**/*.{ts,tsx}"],
    extends: [
      js.configs.recommended,
      ...tseslint.configs.strictTypeChecked,
      ...pluginQuery.configs["flat/recommended"],
    ],
    languageOptions: {
      ecmaVersion: 2023,
      globals: globals.browser,
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "no-restricted-syntax": ["error", ...htmlSinks, ...safetyBans, ...compositionBan],
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" },
      ],
      "@typescript-eslint/no-confusing-void-expression": ["error", { ignoreArrowShorthand: true }],
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    },
  },
  {
    files: ["src/live/**/*.tsx"],
    ignores: ["src/live/list-page.tsx", "src/live/field-error.tsx"],
    rules: { "no-restricted-syntax": ["error", ...htmlSinks, ...safetyBans, ...compositionBan, ...sharedParts] },
  },
  {
    files: ["*.config.{js,ts}", "build/**/*.ts", "demo/**/*.{ts,tsx}", "dev/**/*.ts", "console/**/*.{ts,tsx}"],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    languageOptions: { ecmaVersion: 2023, globals: globals.node },
    rules: {
      "no-restricted-syntax": ["error", ...htmlSinks],
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" },
      ],
    },
  },
  {
    files: ["console/verify*.mjs"],
    extends: [js.configs.recommended],
    languageOptions: { ecmaVersion: 2023, globals: { ...globals.node, ...globals.browser } },
    rules: { "no-restricted-syntax": ["error", ...htmlSinks] },
  },
  {
    // Node automation scripts (ES modules). The HTML-sink bans are left out: they would flag
    // Node stream and socket write() calls.
    files: ["scripts/**/*.mjs"],
    extends: [js.configs.recommended],
    languageOptions: { ecmaVersion: 2023, globals: globals.nodeBuiltin },
  },
  {
    // Browser globals for the callbacks these Playwright tests pass to page.evaluate.
    files: ["scripts/demo.test.mjs", "scripts/layout.test.mjs", "scripts/live-core.test.mjs"],
    languageOptions: { globals: { ...globals.nodeBuiltin, ...globals.browser } },
  },
  {
    files: ["console/**/*.{ts,tsx}", "simulator/**/*.{ts,tsx}"],
    extends: [js.configs.recommended, ...tseslint.configs.strictTypeChecked],
    languageOptions: {
      globals: globals.browser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { "react-hooks": reactHooks },
    rules: {
      "no-restricted-syntax": ["error", ...htmlSinks, ...safetyBans, ...compositionBan],
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "error",
      "@typescript-eslint/no-confusing-void-expression": ["error", { ignoreArrowShorthand: true }],
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
      "@typescript-eslint/no-floating-promises": "error",
    },
  },
  {
    files: ["build/**/*.ts", "demo/**/*.{ts,tsx}", "dev/**/*.ts"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      "@typescript-eslint/no-floating-promises": ["error", { ignoreVoid: false }],
    },
  },
  {
    files: ["**/*.test.{ts,tsx}", "src/test/**/*.{ts,tsx}"],
    rules: {
      "@typescript-eslint/no-non-null-assertion": "off",
      "@typescript-eslint/require-await": "off",
      "@typescript-eslint/unbound-method": "off",
    },
  },
);
