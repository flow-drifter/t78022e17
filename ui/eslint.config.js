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

export default tseslint.config(
  { ignores: ["dist", "node_modules", "src/api/schema.d.ts", "coverage"] },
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
      "no-restricted-syntax": ["error", ...htmlSinks, ...safetyBans],
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" },
      ],
      "@typescript-eslint/no-confusing-void-expression": ["error", { ignoreArrowShorthand: true }],
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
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
  {
    // Rebuilt code stands on the shared patterns alone (DESIGN §10): not on the old shared
    // components, which the old pages keep until they are rebuilt, and not on an old page.
    // Patterns and the shell also stay free of features, except the two the shell is made of.
    files: ["src/features/**/*.{ts,tsx}", "src/components/patterns/**/*.{ts,tsx}", "src/components/layout/**/*.{ts,tsx}", "src/routes/**/*.{ts,tsx}"],
    ignores: ["**/*.test.{ts,tsx}"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            { group: ["@/components/common/*"], message: "Use @/components/patterns: the old shared components are for pages not rebuilt yet (DESIGN §10)." },
            { group: ["@/pages/*"], message: "A rebuilt feature does not import an old page: move what it needs into the feature or a pattern (DESIGN §10)." },
          ],
        },
      ],
    },
  },
  {
    files: ["src/routes/**/*.{ts,tsx}"],
    // A route module names the page it loads; until a page is rebuilt that is a file under pages/.
    rules: { "no-restricted-imports": "off" },
  },
  {
    files: ["src/components/patterns/**/*.{ts,tsx}"],
    ignores: ["**/*.test.{ts,tsx}"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            { group: ["@/components/common/*", "@/pages/*"], message: "Patterns do not depend on old pages or old shared components (DESIGN §10)." },
            { group: ["@/features/*"], message: "A pattern knows no feature: take what it needs as props (DESIGN §10)." },
          ],
        },
      ],
    },
  },
  {
    files: ["*.config.{js,ts}", "demo/**/*.{ts,tsx}", "dev/**/*.ts", "console/**/*.{ts,tsx}"],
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
    files: ["console/**/*.{ts,tsx}"],
    extends: [...tseslint.configs.strictTypeChecked],
    languageOptions: {
      globals: globals.browser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { "react-hooks": reactHooks },
    rules: {
      "no-restricted-syntax": ["error", ...htmlSinks, ...safetyBans],
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "error",
      "@typescript-eslint/no-confusing-void-expression": ["error", { ignoreArrowShorthand: true }],
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
      "@typescript-eslint/no-floating-promises": "error",
    },
  },
  {
    files: ["demo/**/*.{ts,tsx}", "dev/**/*.ts"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      "@typescript-eslint/no-floating-promises": ["error", { ignoreVoid: false }],
    },
  },
);
