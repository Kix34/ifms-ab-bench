import js from "@eslint/js";
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "src/gen"] },
  {
    files: ["scripts/**/*.ts"],
    languageOptions: { globals: globals.node },
  },
  {
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    files: ["**/*.{ts,tsx}"],
    languageOptions: { ecmaVersion: 2022, globals: globals.browser },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Tokens must stay in memory only (security requirement).
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: "Do not persist tokens: keep them in memory." },
        { name: "sessionStorage", message: "Do not persist tokens: keep them in memory." },
      ],
      "no-restricted-properties": [
        "error",
        { object: "window", property: "localStorage", message: "Keep tokens in memory." },
        { object: "window", property: "sessionStorage", message: "Keep tokens in memory." },
      ],
    },
  },
);
