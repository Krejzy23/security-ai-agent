// Original local rules, deliberately small and conservative. No registry rules are downloaded.
export const semgrepRules = {
  rules: [
    { id: 'appsec-js-eval', languages: ['javascript', 'typescript'], severity: 'WARNING', message: 'Review dynamic evaluation of JavaScript.', pattern: 'eval(...)' },
    { id: 'appsec-js-function-constructor', languages: ['javascript', 'typescript'], severity: 'WARNING', message: 'Review dynamically constructed JavaScript functions.', pattern: 'new Function(...)' },
    { id: 'appsec-js-dangerous-html', languages: ['javascript', 'typescript'], severity: 'WARNING', message: 'Review direct HTML assignment for untrusted input.', pattern: '$ELEMENT.innerHTML = $VALUE' },
    { id: 'appsec-js-child-process-exec', languages: ['javascript', 'typescript'], severity: 'WARNING', message: 'Review shell command execution for untrusted input.', patterns: [{ 'pattern-either': [{ pattern: 'require("child_process").exec(...)' }, { pattern: 'require("node:child_process").exec(...)' }] }] },
  ],
};

// Use only the bundled default rules of the explicitly selected Gitleaks version.
export const gitleaksRules = '[extend]\nuseDefault = true\n';
