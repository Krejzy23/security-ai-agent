import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import globals from 'globals';

export default tseslint.config(
  { ignores: ['**/dist/**', '**/coverage/**', '**/node_modules/**', '**/db/migrations/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  { files: ['server/**/*.ts', 'packages/**/*.ts', '**/*.config.ts', '*.js'], languageOptions: { globals: globals.node } },
  { files: ['client/src/**/*.{ts,tsx}'], languageOptions: { globals: globals.browser } },
);
