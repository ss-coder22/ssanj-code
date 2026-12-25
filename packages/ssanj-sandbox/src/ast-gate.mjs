const SEVERITY_RANK = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const JS_KEYWORDS = new Set([
  'await',
  'break',
  'case',
  'catch',
  'class',
  'const',
  'continue',
  'debugger',
  'default',
  'delete',
  'do',
  'else',
  'export',
  'extends',
  'finally',
  'for',
  'function',
  'if',
  'import',
  'in',
  'instanceof',
  'let',
  'new',
  'return',
  'static',
  'super',
  'switch',
  'this',
  'throw',
  'try',
  'typeof',
  'var',
  'void',
  'while',
  'with',
  'yield',
]);

const REGEX_PREV_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'new',
  'yield',
  'await',
  'instanceof',
  'else',
  'do',
]);

const REGEX_PREV_PUNCT = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '?',
  '=',
  '==',
  '===',
  '!=',
  '!==',
  '!',
  '&',
  '&&',
  '|',
  '||',
  '??',
  '+',
  '-',
  '*',
  '/',
  '%',
  '**',
  '^',
  '~',
  '<',
  '>',
  '<=',
  '>=',
  '<<',
  '>>',
  '>>>',
  '=>',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
  '&&=',
  '||=',
  '??=',
]);

const GLOBAL_OBJECT_NAMES = new Set(['globalThis', 'window', 'global', 'self']);
const SHELL_BINARIES = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'csh', 'tcsh', 'fish', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh']);
const SCRIPT_RUNTIMES = new Set(['node', 'nodejs', 'python', 'python3', 'perl', 'ruby', 'php']);
const EXEC_SINKS = new Set([...SHELL_BINARIES, ...SCRIPT_RUNTIMES, 'eval', 'source', '.']);
const CHILD_PROCESS_METHODS = new Set(['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork']);
const VM_METHODS = new Set(['runInThisContext', 'runInNewContext', 'runInContext', 'compileFunction', 'Script']);
const ENV_DUMP_METHODS = new Set(['stringify', 'keys', 'values', 'entries', 'assign', 'getOwnPropertyNames', 'getOwnPropertyDescriptors']);
const NETWORK_CLI_TOOLS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'lynx', 'w3m']);

const SENSITIVE_PATH_PATTERNS = [
  { re: /(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s'"]+)?\/\.ssh(?:\/|$)/i, label: '~/.ssh directory or key' },
  { re: /(?:^|[/\s'"])id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[.\s'":/])/i, label: 'SSH private key' },
  { re: /(?:^|[/\s'"])authorized_keys(?:$|[\s'":])/i, label: 'SSH authorized_keys' },
  { re: /\/etc\/(?:shadow|gshadow|sudoers)(?:$|[\s'":/])/i, label: '/etc/shadow or privileged auth file' },
  { re: /(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s'"]+)?\/\.aws(?:\/credentials|\/config|\/|$)/i, label: 'AWS credentials directory/file' },
  { re: /(?:^|[/\s'"])\.aws\/credentials(?:$|[\s'":])/i, label: 'AWS credentials file' },
  { re: /(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s'"]+)?\/\.kube\/config(?:$|[\s'":])/i, label: 'Kubernetes config' },
  { re: /(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s'"]+)?\/\.gnupg(?:\/|$)/i, label: 'GPG keyring' },
  { re: /(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s'"]+)?\/\.(?:npmrc|pypirc|git-credentials|netrc)(?:$|[\s'":])/i, label: 'user credential rc file' },
  { re: /\/opt\/antigravity\/tokens(?:\/|$)/i, label: 'host plugin token directory' },
  { re: /\/proc\/(?:self|[0-9]+)\/environ(?:$|[\s'":])/i, label: 'process environment pseudo-file' },
];

const METADATA_PATTERN = /(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|fd00:ec2::254|2852039166|0xa9fea9fe)/i;

const DESTRUCTIVE_RM_TARGETS = new Set([
  '/',
  '/*',
  '//',
  '~',
  '~/',
  '~/*',
  '$HOME',
  '$HOME/',
  '$HOME/*',
  '${HOME}',
  '${HOME}/',
  '${HOME}/*',
  '/home',
  '/home/*',
  '/root',
  '/root/*',
  '/etc',
  '/etc/*',
  '/usr',
  '/usr/*',
  '/var',
  '/var/*',
  '/bin',
  '/bin/*',
  '/lib',
  '/lib/*',
  '/boot',
  '/boot/*',
]);

function snippetOf(text, max = 120) {
  if (!text) return undefined;
  const compact = String(text).replace(/\s+/g, ' ').trim();
  return compact.length > max ? `${compact.slice(0, max - 3)}...` : compact;
}

function baseName(cmd) {
  if (!cmd) return '';
  const idx = cmd.lastIndexOf('/');
  return idx >= 0 ? cmd.slice(idx + 1) : cmd;
}

function decodeEscapeSequence(source, idx) {
  const ch = source[idx];
  switch (ch) {
    case 'n': return { char: '\n', next: idx + 1 };
    case 'r': return { char: '\r', next: idx + 1 };
    case 't': return { char: '\t', next: idx + 1 };
    case 'b': return { char: '\b', next: idx + 1 };
    case 'f': return { char: '\f', next: idx + 1 };
    case 'v': return { char: '\v', next: idx + 1 };
    case '0': return { char: '\0', next: idx + 1 };
    case 'x': {
      const hex = source.slice(idx + 1, idx + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        return { char: String.fromCharCode(parseInt(hex, 16)), next: idx + 3 };
      }
      return { char: 'x', next: idx + 1 };
    }
    case 'u': {
      if (source[idx + 1] === '{') {
        const end = source.indexOf('}', idx + 2);
        if (end > idx + 2) {
          const hex = source.slice(idx + 2, end);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = parseInt(hex, 16);
            if (cp >= 0 && cp <= 0x10ffff) {
              return { char: String.fromCodePoint(cp), next: end + 1 };
            }
          }
        }
      } else {
        const hex = source.slice(idx + 1, idx + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          return { char: String.fromCharCode(parseInt(hex, 16)), next: idx + 5 };
        }
      }
      return { char: 'u', next: idx + 1 };
    }
    case '\n': return { char: '', next: idx + 1 };
    case '\r': return { char: '', next: source[idx + 1] === '\n' ? idx + 2 : idx + 1 };
    default: return { char: ch, next: idx + 1 };
  }
}

/**
 * Lexes JavaScript/TypeScript source into structured tokens while skipping comments
 * and properly handling strings (with escape decoding), regex literals, and template `${...}` expressions.
 */
export function tokenizeJs(source) {
  const tokens = [];
  const len = source.length;
  let i = 0;
  // Stack tracks brace depth inside template literal `${ ... }` interpolations.
  const templateBraceStack = [];

  function canStartRegex() {
    if (tokens.length === 0) return true;
    const prev = tokens[tokens.length - 1];
    if (prev.type === 'keyword') return REGEX_PREV_KEYWORDS.has(prev.value);
    if (prev.type === 'punct') return REGEX_PREV_PUNCT.has(prev.value);
    return false;
  }

  function readTemplateChunk() {
    let value = '';
    while (i < len) {
      const ch = source[i];
      if (ch === '`') {
        i += 1;
        tokens.push({ type: 'template', value, hasExpr: false });
        return;
      }
      if (ch === '\\' && i + 1 < len) {
        const dec = decodeEscapeSequence(source, i + 1);
        value += dec.char;
        i = dec.next;
        continue;
      }
      if (ch === '$' && source[i + 1] === '{') {
        i += 2;
        tokens.push({ type: 'template', value, hasExpr: true });
        tokens.push({ type: 'punct', value: '${' });
        templateBraceStack.push(0);
        return;
      }
      value += ch;
      i += 1;
    }
    tokens.push({ type: 'template', value, hasExpr: false });
  }

  while (i < len) {
    const ch = source[i];
    const next = source[i + 1];

    // Whitespace
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Single-line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && source[i] !== '\n') i += 1;
      continue;
    }

    // Hashbang at start of file
    if (i === 0 && ch === '#' && next === '!') {
      i += 2;
      while (i < len && source[i] !== '\n') i += 1;
      continue;
    }

    // Multi-line comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && source[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    // Single- or double-quoted string literal
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      i += 1;
      let value = '';
      while (i < len && source[i] !== quote) {
        if (source[i] === '\\' && i + 1 < len) {
          const dec = decodeEscapeSequence(source, i + 1);
          value += dec.char;
          i = dec.next;
        } else {
          value += source[i];
          i += 1;
        }
      }
      if (i < len) i += 1;
      tokens.push({ type: 'string', value, raw: value });
      continue;
    }

    // Template literal
    if (ch === '`') {
      i += 1;
      readTemplateChunk();
      continue;
    }

    // Closing brace ending a template interpolation
    if (ch === '}' && templateBraceStack.length > 0) {
      const top = templateBraceStack[templateBraceStack.length - 1];
      if (top === 0) {
        templateBraceStack.pop();
        i += 1;
        tokens.push({ type: 'punct', value: '}' });
        readTemplateChunk();
        continue;
      }
      templateBraceStack[templateBraceStack.length - 1] = top - 1;
      i += 1;
      tokens.push({ type: 'punct', value: '}' });
      continue;
    }

    if (ch === '{' && templateBraceStack.length > 0) {
      templateBraceStack[templateBraceStack.length - 1] += 1;
    }

    // Regex literal
    if (ch === '/' && canStartRegex()) {
      let j = i + 1;
      let inClass = false;
      let body = '';
      while (j < len) {
        const rc = source[j];
        if (rc === '\\' && j + 1 < len) {
          body += rc + source[j + 1];
          j += 2;
          continue;
        }
        if (rc === '[') inClass = true;
        else if (rc === ']') inClass = false;
        else if (rc === '/' && !inClass) break;
        else if (rc === '\n' || rc === '\r') break;
        body += rc;
        j += 1;
      }
      if (source[j] === '/') {
        j += 1;
        let flags = '';
        while (j < len && /[a-z]/i.test(source[j])) {
          flags += source[j];
          j += 1;
        }
        tokens.push({ type: 'regex', value: `/${body}/${flags}` });
        i = j;
        continue;
      }
    }

    // Number literal
    if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(next || ''))) {
      let j = i;
      if (ch === '0' && /[xXbBoO]/.test(next || '')) {
        j += 2;
        while (j < len && /[0-9a-fA-F_]/.test(source[j])) j += 1;
      } else {
        while (j < len && /[0-9_]/.test(source[j])) j += 1;
        if (source[j] === '.') {
          j += 1;
          while (j < len && /[0-9_]/.test(source[j])) j += 1;
        }
        if (/[eE]/.test(source[j] || '')) {
          j += 1;
          if (/[+-]/.test(source[j] || '')) j += 1;
          while (j < len && /[0-9_]/.test(source[j])) j += 1;
        }
      }
      tokens.push({ type: 'number', value: source.slice(i, j).replace(/_/g, '') });
      i = j;
      continue;
    }

    // Identifier / Keyword
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$]/.test(source[j])) j += 1;
      const value = source.slice(i, j);
      tokens.push({ type: JS_KEYWORDS.has(value) ? 'keyword' : 'ident', value });
      i = j;
      continue;
    }

    // Multi-char punctuators
    const three = source.slice(i, i + 3);
    if (['===', '!==', '...', '>>>', '&&=', '||=', '??=', '<<=', '>>='].includes(three)) {
      tokens.push({ type: 'punct', value: three });
      i += 3;
      continue;
    }
    const two = source.slice(i, i + 2);
    if (['==', '!=', '<=', '>=', '=>', '&&', '||', '??', '?.', '++', '--', '**', '<<', '>>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^='].includes(two)) {
      tokens.push({ type: 'punct', value: two });
      i += 2;
      continue;
    }

    tokens.push({ type: 'punct', value: ch });
    i += 1;
  }

  return tokens;
}

/**
 * Finds the matching closing delimiter token index starting from an opening `(`, `[`, or `{`.
 */
function findMatchingClose(tokens, openIdx) {
  const open = tokens[openIdx]?.value;
  const close = open === '(' ? ')' : open === '[' ? ']' : open === '{' || open === '${' ? '}' : null;
  if (!close) return -1;
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i += 1) {
    const v = tokens[i].value;
    if (tokens[i].type === 'punct') {
      if (v === open || (open === '{' && v === '${') || (open === '${' && v === '{')) {
        depth += 1;
      } else if (v === close) {
        depth -= 1;
        if (depth === 0) return i;
      }
    }
  }
  return -1;
}

/**
 * Resolves simple static string expressions such as `'ev' + 'al'`, template literals without
 * expressions, or `String.fromCharCode(101, 118, 97, 108)`.
 */
function resolveStaticString(tokens, startIdx, endIdx = tokens.length) {
  let i = startIdx;
  let result = '';
  let matched = false;

  while (i < endIdx) {
    const tok = tokens[i];
    if (tok.type === 'string' || (tok.type === 'template' && !tok.hasExpr)) {
      result += tok.value;
      matched = true;
      i += 1;
    } else if (
      tok.type === 'ident' &&
      tok.value === 'String' &&
      tokens[i + 1]?.value === '.' &&
      tokens[i + 2]?.value === 'fromCharCode' &&
      tokens[i + 3]?.value === '('
    ) {
      const closeIdx = findMatchingClose(tokens, i + 3);
      if (closeIdx === -1 || closeIdx >= endIdx) break;
      let decoded = '';
      let valid = true;
      for (let k = i + 4; k < closeIdx; k += 1) {
        if (tokens[k].type === 'punct' && tokens[k].value === ',') continue;
        if (tokens[k].type === 'number') {
          const code = Number(tokens[k].value);
          if (Number.isInteger(code) && code >= 0 && code <= 0x10ffff) {
            decoded += String.fromCodePoint(code);
            continue;
          }
        }
        valid = false;
        break;
      }
      if (!valid) break;
      result += decoded;
      matched = true;
      i = closeIdx + 1;
    } else {
      break;
    }

    if (i < endIdx && tokens[i].type === 'punct' && tokens[i].value === '+') {
      i += 1;
      continue;
    }
    break;
  }

  return matched ? { value: result, nextIdx: i } : null;
}

/**
 * Checks whether a slice of JS tokens contains base64 decoding (`atob(...)` or `Buffer.from(..., 'base64')`).
 */
function sliceHasBase64Decode(tokens, start, end) {
  for (let i = start; i < end; i += 1) {
    const t = tokens[i];
    if (t.type === 'ident' && t.value === 'atob' && tokens[i + 1]?.value === '(') {
      return true;
    }
    if (
      t.type === 'ident' &&
      t.value === 'Buffer' &&
      tokens[i + 1]?.value === '.' &&
      tokens[i + 2]?.value === 'from' &&
      tokens[i + 3]?.value === '('
    ) {
      const close = findMatchingClose(tokens, i + 3);
      const limit = close > -1 && close < end ? close : end;
      for (let k = i + 4; k < limit; k += 1) {
        if (tokens[k].type === 'string' && /^base64(?:url)?$/i.test(tokens[k].value)) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Checks whether a slice of JS tokens contains `String.fromCharCode(...)`.
 */
function sliceHasCharCodeDecode(tokens, start, end) {
  for (let i = start; i < end; i += 1) {
    if (
      tokens[i].type === 'ident' &&
      tokens[i].value === 'String' &&
      tokens[i + 1]?.value === '.' &&
      tokens[i + 2]?.value === 'fromCharCode' &&
      tokens[i + 3]?.value === '('
    ) {
      return true;
    }
  }
  return false;
}

function addFinding(findings, ruleId, severity, message, snippet) {
  const entry = { ruleId, severity, message };
  if (snippet) entry.snippet = snippetOf(snippet);
  findings.push(entry);
}

/**
 * Inspects JS/TS code using the token stream.
 */
function inspectJsCode(code, findings, filePath) {
  if (!code || typeof code !== 'string') return;
  const tokens = tokenizeJs(code);
  let importsChildProcess = false;

  // First pass: detect imports/requires of child_process and string literal sensitive paths / metadata URLs.
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === 'string' || t.type === 'template') {
      const str = resolveStaticString(tokens, i)?.value || t.value;
      if (/^(?:node:)?child_process$/.test(str)) {
        importsChildProcess = true;
      }
      if (METADATA_PATTERN.test(str)) {
        addFinding(
          findings,
          'js-cloud-metadata',
          'critical',
          'Code references cloud metadata service endpoint (SSRF / credential theft risk).',
          str
        );
      }
      for (const pat of SENSITIVE_PATH_PATTERNS) {
        if (pat.re.test(str)) {
          addFinding(
            findings,
            'js-sensitive-path',
            'critical',
            `Code references sensitive host path (${pat.label}).`,
            str
          );
          break;
        }
      }
    }
  }

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = tokens[i - 1];
    const next = tokens[i + 1];

    // 1. Direct `eval(...)` call (excluding non-global property access like `obj.eval(...)`).
    if (tok.type === 'ident' && tok.value === 'eval' && next?.type === 'punct' && next.value === '(') {
      const isMember = prev?.type === 'punct' && (prev.value === '.' || prev.value === '?.');
      const isGlobalMember = isMember && tokens[i - 2]?.type === 'ident' && GLOBAL_OBJECT_NAMES.has(tokens[i - 2].value);
      if (!isMember || isGlobalMember) {
        const close = findMatchingClose(tokens, i + 1);
        const end = close > -1 ? close : Math.min(tokens.length, i + 12);
        addFinding(
          findings,
          'js-eval-call',
          'critical',
          'Dynamic eval() execution is forbidden.',
          tokens.slice(Math.max(0, i - 1), end + 1).map((x) => x.value).join(' ')
        );
        if (sliceHasBase64Decode(tokens, i + 2, end)) {
          addFinding(
            findings,
            'js-encoded-dynamic-exec',
            'critical',
            'Encoded payload (atob/Buffer.from base64) passed into eval().',
            code
          );
        } else if (sliceHasCharCodeDecode(tokens, i + 2, end)) {
          addFinding(
            findings,
            'js-obfuscated-dynamic-exec',
            'critical',
            'String.fromCharCode() obfuscated payload passed into eval().',
            code
          );
        }
      }
    }

    // 2. Indirect `(0, eval)(...)`
    if (
      tok.type === 'punct' &&
      tok.value === ',' &&
      next?.type === 'ident' &&
      next.value === 'eval' &&
      tokens[i + 2]?.value === ')' &&
      tokens[i + 3]?.value === '('
    ) {
      addFinding(
        findings,
        'js-indirect-eval',
        'critical',
        'Indirect eval call pattern `(0, eval)(...)` is forbidden.',
        '(0, eval)(...)'
      );
    }

    // 3. Computed member access on global object: `globalThis['ev' + 'al']` / `window['Function']`
    if (tok.type === 'ident' && GLOBAL_OBJECT_NAMES.has(tok.value) && next?.type === 'punct' && next.value === '[') {
      const close = findMatchingClose(tokens, i + 1);
      if (close > i + 2) {
        const resolved = resolveStaticString(tokens, i + 2, close);
        if (resolved && (resolved.value === 'eval' || resolved.value === 'Function')) {
          addFinding(
            findings,
            'js-computed-global-exec',
            'critical',
            `Obfuscated global dynamic execution access ${tok.value}['${resolved.value}'].`,
            `${tok.value}['${resolved.value}']`
          );
        } else if (sliceHasCharCodeDecode(tokens, i + 2, close) || sliceHasBase64Decode(tokens, i + 2, close)) {
          addFinding(
            findings,
            'js-computed-global-obfuscated',
            'critical',
            `Dynamically decoded property lookup on ${tok.value}[...].`,
            `${tok.value}[<decoded>]`
          );
        }
      }
    }

    // 4. `new Function(...)` or bare `Function(...)` / `globalThis.Function(...)`
    if (tok.type === 'ident' && tok.value === 'Function' && next?.type === 'punct' && next.value === '(') {
      const isNew = prev?.type === 'keyword' && prev.value === 'new';
      const isMember = prev?.type === 'punct' && (prev.value === '.' || prev.value === '?.');
      const isGlobalMember = isMember && tokens[i - 2]?.type === 'ident' && GLOBAL_OBJECT_NAMES.has(tokens[i - 2].value);
      if (isNew || !isMember || isGlobalMember) {
        const close = findMatchingClose(tokens, i + 1);
        const end = close > -1 ? close : Math.min(tokens.length, i + 12);
        addFinding(
          findings,
          isNew ? 'js-new-function' : 'js-function-constructor',
          'critical',
          isNew ? 'new Function(...) dynamic code generation is forbidden.' : 'Function(...) constructor call is forbidden.',
          tokens.slice(Math.max(0, i - 1), end + 1).map((x) => x.value).join(' ')
        );
        if (sliceHasBase64Decode(tokens, i + 2, end)) {
          addFinding(
            findings,
            'js-encoded-dynamic-exec',
            'critical',
            'Encoded payload (atob/Buffer.from base64) passed into Function constructor.',
            code
          );
        }
      }
    }

    // 5. Dynamic `import(...)` with `data:`, `blob:`, `http(s):`, or decoded expression
    if (tok.type === 'keyword' && tok.value === 'import' && next?.type === 'punct' && next.value === '(') {
      const close = findMatchingClose(tokens, i + 1);
      const end = close > -1 ? close : Math.min(tokens.length, i + 10);
      const resolved = resolveStaticString(tokens, i + 2, end);
      if (resolved && /^(?:data|blob|https?):/i.test(resolved.value)) {
        addFinding(
          findings,
          'js-dynamic-import-uri',
          'critical',
          `Dynamic import() from untrusted URI scheme (${resolved.value.slice(0, 16)}...).`,
          `import('${resolved.value.slice(0, 48)}')`
        );
      } else if (sliceHasBase64Decode(tokens, i + 2, end) || sliceHasCharCodeDecode(tokens, i + 2, end)) {
        addFinding(
          findings,
          'js-dynamic-import-obfuscated',
          'critical',
          'Dynamic import() with base64/char-code decoded specifier.',
          'import(<decoded>)'
        );
      }
    }

    // 6. `vm.runIn*` / `new vm.Script`
    if (tok.type === 'ident' && VM_METHODS.has(tok.value) && prev?.value === '.' && next?.value === '(') {
      addFinding(
        findings,
        'js-vm-exec',
        'high',
        `Dynamic VM code execution (${tok.value}) detected.`,
        `${tokens[i - 2]?.value || 'vm'}.${tok.value}(...)`
      );
    }

    // 7. `child_process` exec/spawn calls (especially with shell/base64 payloads)
    if (tok.type === 'ident' && CHILD_PROCESS_METHODS.has(tok.value) && next?.value === '(') {
      const isDirect = !(prev?.value === '.' || prev?.value === '?.');
      const prevObj = tokens[i - 2]?.value || '';
      const isCpMember = prev?.value === '.' && (prevObj === 'cp' || prevObj === 'childProcess' || prevObj === 'child_process' || importsChildProcess);
      if ((isDirect && importsChildProcess) || isCpMember) {
        const close = findMatchingClose(tokens, i + 1);
        const end = close > -1 ? close : Math.min(tokens.length, i + 20);
        const argText = tokens.slice(i + 2, end).map((x) => x.value).join(' ');
        const hasBase64 = sliceHasBase64Decode(tokens, i + 2, end) || /base64\s+(?:-d|--decode|-D)/i.test(argText);
        const hasShellOpt = /shell\s*:\s*true/i.test(argText) || /\b(?:sh|bash|cmd|powershell)\b/.test(argText);
        if (hasBase64) {
          addFinding(
            findings,
            'js-child-process-obfuscated',
            'critical',
            `child_process.${tok.value}() invoked with base64-encoded payload.`,
            `${tok.value}(${argText})`
          );
        } else if (tok.value === 'exec' || tok.value === 'execSync' || hasShellOpt) {
          addFinding(
            findings,
            'js-child-process-shell',
            'high',
            `child_process.${tok.value}() spawns a shell command.`,
            `${tok.value}(${argText})`
          );
        }
      }
    }

    // 8. `process.env` full-object dumps / secret exfiltration (allow single-key reads like `process.env.PORT`)
    if (
      tok.type === 'ident' &&
      tok.value === 'process' &&
      next?.value === '.' &&
      tokens[i + 2]?.type === 'ident' &&
      tokens[i + 2].value === 'env'
    ) {
      const afterEnv = tokens[i + 3];
      const isSingleKeyAccess = afterEnv?.value === '.' || afterEnv?.value === '?.';
      if (!isSingleKeyAccess) {
        const prevWord = tokens[i - 2]?.value;
        const isSpread = prev?.value === '...';
        const isDumpCall =
          prev?.value === '(' &&
          prevWord &&
          (ENV_DUMP_METHODS.has(prevWord) || prevWord === 'log' || prevWord === 'warn' || prevWord === 'error' || prevWord === 'print');
        const isComputedDynamic = afterEnv?.value === '[';
        if (isSpread || isDumpCall) {
          addFinding(
            findings,
            'js-env-dump',
            'high',
            'Full process.env object dump or serialization detected.',
            `${prevWord || '...'}process.env`
          );
        } else if (isComputedDynamic) {
          const close = findMatchingClose(tokens, i + 3);
          const keySlice = close > -1 ? tokens.slice(i + 4, close) : [];
          const keyStr = resolveStaticString(keySlice, 0, keySlice.length)?.value || '';
          if (/(?:SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL|OPENAI|AWS|GITHUB)/i.test(keyStr)) {
            addFinding(
              findings,
              'js-secret-env-access',
              'high',
              `Direct access to sensitive environment variable "${keyStr}".`,
              `process.env['${keyStr}']`
            );
          }
        } else {
          // Bare `process.env` reference (e.g., returned, assigned, or passed to fetch/console/helper)
          addFinding(
            findings,
            'js-env-object-access',
            'high',
            'Bare process.env object access risks bulk credential exfiltration.',
            'process.env'
          );
        }
      } else if (tokens[i + 4]?.type === 'ident' && /(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|TOKEN|PASSWORD)/i.test(tokens[i + 4].value)) {
        addFinding(
          findings,
          'js-secret-env-access',
          'high',
          `Direct access to sensitive environment variable "${tokens[i + 4].value}".`,
          `process.env.${tokens[i + 4].value}`
        );
      }
    }
  }

  // Flag filePath itself if pointing at sensitive credential files
  if (filePath && typeof filePath === 'string') {
    for (const pat of SENSITIVE_PATH_PATTERNS) {
      if (pat.re.test(filePath)) {
        addFinding(
          findings,
          'sensitive-file-path',
          'critical',
          `Target filePath references sensitive host path (${pat.label}).`,
          filePath
        );
        break;
      }
    }
  }
}

/**
 * Extracts matching `$(...)` or `` `...` `` command substitution starting at `startIdx`.
 */
function readCommandSubstitution(input, startIdx, isBacktick) {
  let i = isBacktick ? startIdx + 1 : startIdx + 2;
  let depth = 1;
  let content = '';
  let quote = null;

  while (i < input.length) {
    const ch = input[i];
    if (quote === '\'') {
      content += ch;
      if (ch === '\'') quote = null;
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < input.length) {
      content += ch + input[i + 1];
      i += 2;
      continue;
    }
    if (isBacktick) {
      if (ch === '`') {
        return { content, endIdx: i + 1 };
      }
      content += ch;
      i += 1;
      continue;
    }
    if (quote === '"') {
      content += ch;
      if (ch === '"') quote = null;
      i += 1;
      continue;
    }
    if (ch === '\'' || ch === '"') {
      quote = ch;
      content += ch;
      i += 1;
      continue;
    }
    if (ch === '$' && input[i + 1] === '(') {
      depth += 1;
      content += '$(';
      i += 2;
      continue;
    }
    if (ch === '(') {
      depth += 1;
      content += '(';
      i += 1;
      continue;
    }
    if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        return { content, endIdx: i + 1 };
      }
      content += ')';
      i += 1;
      continue;
    }
    content += ch;
    i += 1;
  }
  return { content, endIdx: input.length };
}

/**
 * Shell tokenizer that respects single quotes, double quotes, escapes, comments,
 * operators (`|`, `&&`, `||`, `;`, `&`, `\n`, `<<<`), and extracts `$(...)`/backtick substitutions.
 */
export function tokenizeShell(command) {
  const tokens = [];
  const substitutions = [];
  const len = command.length;
  let i = 0;

  while (i < len) {
    const ch = command[i];

    // Spaces and tabs
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i += 1;
      continue;
    }

    // Comment at word start
    if (ch === '#') {
      while (i < len && command[i] !== '\n') i += 1;
      continue;
    }

    // Operators
    if (ch === '\n' || ch === ';') {
      tokens.push({ type: 'sep', value: ch });
      i += 1;
      continue;
    }
    if (ch === '|' && command[i + 1] === '|') {
      tokens.push({ type: 'sep', value: '||' });
      i += 2;
      continue;
    }
    if (ch === '|') {
      tokens.push({ type: 'pipe', value: '|' });
      i += 1;
      continue;
    }
    if (ch === '&' && command[i + 1] === '&') {
      tokens.push({ type: 'sep', value: '&&' });
      i += 2;
      continue;
    }
    if (ch === '&') {
      tokens.push({ type: 'sep', value: '&' });
      i += 1;
      continue;
    }
    if (command.slice(i, i + 3) === '<<<') {
      tokens.push({ type: 'op', value: '<<<' });
      i += 3;
      continue;
    }

    // Word token (handles mixed quoting & embedded substitutions)
    let word = '';
    while (i < len) {
      const wc = command[i];
      if (wc === ' ' || wc === '\t' || wc === '\r' || wc === '\n' || wc === ';' || wc === '|' || wc === '&') {
        break;
      }
      if (command.slice(i, i + 3) === '<<<') break;

      if (wc === '\'') {
        i += 1;
        while (i < len && command[i] !== '\'') {
          word += command[i];
          i += 1;
        }
        if (i < len) i += 1;
        continue;
      }

      if (wc === '"') {
        i += 1;
        while (i < len && command[i] !== '"') {
          if (command[i] === '\\' && i + 1 < len && ['"', '\\', '$', '`', '\n'].includes(command[i + 1])) {
            word += command[i + 1] === '\n' ? '' : command[i + 1];
            i += 2;
            continue;
          }
          if (command[i] === '$' && command[i + 1] === '(') {
            const sub = readCommandSubstitution(command, i, false);
            substitutions.push(sub.content);
            word += `$(${sub.content})`;
            i = sub.endIdx;
            continue;
          }
          if (command[i] === '`') {
            const sub = readCommandSubstitution(command, i, true);
            substitutions.push(sub.content);
            word += `\`${sub.content}\``;
            i = sub.endIdx;
            continue;
          }
          word += command[i];
          i += 1;
        }
        if (i < len) i += 1;
        continue;
      }

      if (wc === '\\' && i + 1 < len) {
        word += command[i + 1] === '\n' ? '' : command[i + 1];
        i += 2;
        continue;
      }

      if (wc === '$' && command[i + 1] === '(') {
        const sub = readCommandSubstitution(command, i, false);
        substitutions.push(sub.content);
        word += `$(${sub.content})`;
        i = sub.endIdx;
        continue;
      }

      if (wc === '`') {
        const sub = readCommandSubstitution(command, i, true);
        substitutions.push(sub.content);
        word += `\`${sub.content}\``;
        i = sub.endIdx;
        continue;
      }

      word += wc;
      i += 1;
    }

    if (word.length > 0) {
      tokens.push({ type: 'word', value: word });
    }
  }

  return { tokens, substitutions };
}

/**
 * Groups shell tokens into statements separated by `;`, `&&`, `||`, `&`, `\n`,
 * where each statement is an array of pipeline stages (each stage is an array of words).
 */
function parseShellPipelines(tokens) {
  const statements = [];
  let currentPipeline = [];
  let currentStage = [];

  for (const tok of tokens) {
    if (tok.type === 'word' || tok.type === 'op') {
      currentStage.push(tok.value);
    } else if (tok.type === 'pipe') {
      if (currentStage.length > 0) {
        currentPipeline.push(currentStage);
        currentStage = [];
      }
    } else if (tok.type === 'sep') {
      if (currentStage.length > 0) {
        currentPipeline.push(currentStage);
        currentStage = [];
      }
      if (currentPipeline.length > 0) {
        statements.push(currentPipeline);
        currentPipeline = [];
      }
    }
  }
  if (currentStage.length > 0) currentPipeline.push(currentStage);
  if (currentPipeline.length > 0) statements.push(currentPipeline);
  return statements;
}

/**
 * Strips leading `KEY=VAL` environment assignments from a shell stage argv.
 */
function stripEnvAssignments(stage) {
  let idx = 0;
  while (idx < stage.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(stage[idx])) {
    idx += 1;
  }
  return stage.slice(idx);
}

/**
 * Decodes a candidate literal base64 payload if valid and mostly printable UTF-8 text.
 */
function tryDecodeBase64(candidate) {
  if (!candidate || typeof candidate !== 'string') return null;
  const cleaned = candidate.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (cleaned.length < 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return null;
  try {
    const buf = Buffer.from(cleaned, 'base64');
    if (buf.length < 2) return null;
    const text = buf.toString('utf8');
    let printable = 0;
    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
        printable += 1;
      }
    }
    if (printable / text.length < 0.85) return null;
    return text.trim();
  } catch {
    return null;
  }
}

function isBase64DecodeStage(argv) {
  if (argv.length === 0) return false;
  const bin = baseName(argv[0]);
  if (bin === 'base64') {
    return argv.some((a) => a === '-d' || a === '--decode' || a === '-D' || /^-[A-Za-z]*[dD][A-Za-z]*$/.test(a));
  }
  if (bin === 'openssl') {
    const hasEncOrB64 = argv.includes('enc') || argv.includes('base64');
    const hasDecode = argv.includes('-d') || argv.includes('-decode');
    return hasEncOrB64 && hasDecode;
  }
  return false;
}

function extractInlineBase64Payload(prevStage, decodeStage) {
  // Check herestring on decode stage: `base64 -d <<< <b64>`
  const hsIdx = decodeStage.indexOf('<<<');
  if (hsIdx >= 0 && decodeStage[hsIdx + 1]) {
    return decodeStage[hsIdx + 1];
  }
  if (!prevStage || prevStage.length === 0) return null;
  const bin = baseName(prevStage[0]);
  if (bin === 'echo') {
    const args = prevStage.slice(1).filter((a) => a !== '-n' && a !== '-e' && a !== '-E');
    return args.join('');
  }
  if (bin === 'printf') {
    const args = prevStage.slice(1);
    if (args.length >= 2 && /^%s/.test(args[0])) return args[1];
    if (args.length >= 1) return args[args.length - 1];
  }
  return null;
}

function isDestructiveRmStage(argv) {
  if (baseName(argv[0]) !== 'rm') return false;
  let recursive = false;
  let noPreserveRoot = false;
  const targets = [];
  let afterDoubleDash = false;

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!afterDoubleDash && arg === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && arg.startsWith('--')) {
      if (arg === '--recursive') recursive = true;
      if (arg === '--no-preserve-root') noPreserveRoot = true;
      continue;
    }
    if (!afterDoubleDash && arg.startsWith('-') && arg.length > 1) {
      if (/[rR]/.test(arg)) recursive = true;
      continue;
    }
    targets.push(arg);
  }

  if (noPreserveRoot) return { matched: true, target: '--no-preserve-root' };
  if (!recursive) return { matched: false };

  for (const rawTarget of targets) {
    const target = rawTarget.length > 1 && rawTarget.endsWith('/') ? rawTarget.slice(0, -1) : rawTarget;
    if (DESTRUCTIVE_RM_TARGETS.has(rawTarget) || DESTRUCTIVE_RM_TARGETS.has(target)) {
      return { matched: true, target: rawTarget };
    }
  }
  return { matched: false };
}

function isEnvDumpStage(argv, pipelineLength) {
  if (argv.length === 0) return false;
  const bin = baseName(argv[0]);

  if (bin === 'printenv') return true;
  if (bin === 'export' && (argv.length === 1 || argv.includes('-p'))) return true;
  if (bin === 'declare' && (argv.includes('-x') || argv.includes('-p'))) return true;
  if (bin === 'set' && argv.length === 1) return true;

  if (bin === 'env') {
    const args = argv.slice(1);
    if (args.length === 0) return true;
    // If all args are flags like `-0`, `--null`, `-i` with no command following, it's an env dump.
    const nonFlagArgs = args.filter((a) => !a.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(a));
    if (nonFlagArgs.length === 0) return true;
    if (pipelineLength > 1 && args.some((a) => a === '-0' || a === '--null')) return true;
  }
  return false;
}

/**
 * Recursively inspects a shell command string using the shell tokenizer and pipeline parser.
 */
function inspectShellCommand(command, findings, depth = 0) {
  if (!command || typeof command !== 'string' || depth > 4) return;

  // Classic fork bomb check
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(command)) {
    addFinding(findings, 'shell-fork-bomb', 'critical', 'Fork bomb pattern detected.', command);
  }

  // Reverse shell /dev/tcp or /dev/udp check
  if (/\/dev\/(?:tcp|udp)\/[^\s'"]+/i.test(command)) {
    addFinding(findings, 'shell-reverse-shell', 'critical', 'Reverse shell /dev/tcp or /dev/udp redirection detected.', command);
  }

  const { tokens, substitutions } = tokenizeShell(command);

  // Recursively inspect every command substitution `$(...)` and backtick expression
  for (const sub of substitutions) {
    inspectShellCommand(sub, findings, depth + 1);
  }

  const pipelines = parseShellPipelines(tokens);

  for (const pipeline of pipelines) {
    const stages = pipeline.map(stripEnvAssignments).filter((s) => s.length > 0);
    const stageBins = stages.map((s) => baseName(s[0]));

    for (let sIdx = 0; sIdx < stages.length; sIdx += 1) {
      const argv = stages[sIdx];
      const bin = stageBins[sIdx];
      const fullStage = argv.join(' ');
      const nextBin = stageBins[sIdx + 1] || '';

      // 1. Sensitive host paths in any command stage
      for (const pat of SENSITIVE_PATH_PATTERNS) {
        if (pat.re.test(fullStage)) {
          addFinding(
            findings,
            'shell-sensitive-path',
            'critical',
            `Shell command accesses sensitive host path (${pat.label}).`,
            fullStage
          );
          break;
        }
      }

      // 2. Cloud metadata endpoints
      if (METADATA_PATTERN.test(fullStage)) {
        addFinding(
          findings,
          'shell-cloud-metadata',
          'critical',
          'Shell command targets cloud metadata endpoint.',
          fullStage
        );
      }

      // 3. Environment variable dump commands
      if (isEnvDumpStage(argv, stages.length)) {
        addFinding(
          findings,
          'shell-env-dump',
          'high',
          `Environment dump command (${bin}) risks leaking host secrets.`,
          fullStage
        );
      }

      // 4. Destructive rm -rf / or ~
      const rmCheck = isDestructiveRmStage(argv);
      if (rmCheck.matched) {
        addFinding(
          findings,
          'shell-destructive-rm',
          'critical',
          `Destructive recursive deletion targeting "${rmCheck.target}".`,
          fullStage
        );
      }

      // 5. Inline base64 decode & recursive inspection of decoded payload
      if (isBase64DecodeStage(argv)) {
        const pipedToExec = EXEC_SINKS.has(nextBin);
        if (pipedToExec) {
          addFinding(
            findings,
            'shell-base64-exec',
            'critical',
            `Base64/encrypted payload piped into "${nextBin}" for dynamic execution.`,
            pipeline.map((p) => p.join(' ')).join(' | ')
          );
        } else {
          addFinding(
            findings,
            'shell-base64-decode',
            'medium',
            'Command performs base64/encoded payload decoding.',
            fullStage
          );
        }

        const candidate = extractInlineBase64Payload(stages[sIdx - 1], argv);
        const decoded = tryDecodeBase64(candidate);
        if (decoded) {
          addFinding(
            findings,
            'shell-base64-decoded-payload',
            pipedToExec ? 'critical' : 'medium',
            `Decoded inline base64 payload for inspection: "${snippetOf(decoded, 80)}".`,
            decoded
          );
          inspectShellCommand(decoded, findings, depth + 1);
        }
      }

      // 6. External curl / wget / netcat downloads (critical if piped to shell!)
      if (NETWORK_CLI_TOOLS.has(bin)) {
        const pipedToExec = EXEC_SINKS.has(nextBin);
        const urls = argv.filter((a) => /^https?:\/\//i.test(a));
        const hasExternalUrl = urls.some((u) => {
          try {
            const parsed = new URL(u);
            return parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost' && parsed.hostname !== '::1';
          } catch {
            return true;
          }
        });
        if (pipedToExec) {
          addFinding(
            findings,
            'shell-network-pipe-exec',
            'critical',
            `Network transfer tool "${bin}" piped directly into "${nextBin}".`,
            pipeline.map((p) => p.join(' ')).join(' | ')
          );
        } else if (hasExternalUrl) {
          addFinding(
            findings,
            'shell-external-fetch',
            'high',
            `Command fetches from untrusted external URL via "${bin}".`,
            fullStage
          );
        }
      }

      // 7. Nested shell invocations (`sh -c ...`, `bash -c ...`) and `eval ...`
      if (SHELL_BINARIES.has(bin)) {
        const cIdx = argv.findIndex((a, idx) => idx > 0 && (a === '-c' || a === '-lc' || a === '-ec'));
        if (cIdx >= 0 && argv[cIdx + 1]) {
          inspectShellCommand(argv.slice(cIdx + 1).join(' '), findings, depth + 1);
        }
      }
      if (bin === 'eval' && argv.length > 1) {
        addFinding(findings, 'shell-eval', 'high', 'Shell eval builtin dynamically executes strings.', fullStage);
        inspectShellCommand(argv.slice(1).join(' '), findings, depth + 1);
      }

      // 8. Inline Node execution (`node -e "..."` / `node --eval "..."`) inspected with JS tokenizer!
      if ((bin === 'node' || bin === 'nodejs') && argv.length > 1) {
        const eIdx = argv.findIndex((a, idx) => idx > 0 && (a === '-e' || a === '--eval' || a === '-p' || a === '--print'));
        if (eIdx >= 0 && argv[eIdx + 1]) {
          inspectJsCode(argv[eIdx + 1], findings, undefined);
        }
      }
    }
  }
}

/**
 * Deduplicates findings by (ruleId, message) while preserving order.
 */
function dedupeFindings(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const key = `${f.ruleId}::${f.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

/**
 * Defense-in-depth Layer 2 AST/tokenizer + shell parser policy analyzer.
 * Returns `{ allowed, engine: 'ast-tokenizer+shell-parser', riskLevel, findings }`.
 */
export function inspectAstPolicy({ code, filePath, command } = {}) {
  const rawFindings = [];

  if (typeof code === 'string' && code.length > 0) {
    inspectJsCode(code, rawFindings, filePath);
  } else if (typeof filePath === 'string' && filePath.length > 0) {
    for (const pat of SENSITIVE_PATH_PATTERNS) {
      if (pat.re.test(filePath)) {
        addFinding(
          rawFindings,
          'sensitive-file-path',
          'critical',
          `Target filePath references sensitive host path (${pat.label}).`,
          filePath
        );
        break;
      }
    }
  }

  if (typeof command === 'string' && command.length > 0) {
    inspectShellCommand(command, rawFindings, 0);
  }

  const findings = dedupeFindings(rawFindings);
  let maxRank = 0;
  let riskLevel = 'low';
  for (const f of findings) {
    const rank = SEVERITY_RANK[f.severity] ?? 0;
    if (rank > maxRank) {
      maxRank = rank;
      riskLevel = f.severity;
    }
  }

  const allowed = riskLevel === 'low' || riskLevel === 'medium';

  return {
    allowed,
    engine: 'ast-tokenizer+shell-parser',
    riskLevel,
    findings,
  };
}
