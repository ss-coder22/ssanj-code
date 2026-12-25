/**
 * Escapes a value for inclusion inside a single-quoted PowerShell string literal.
 * @param {string} value
 * @returns {string}
 */
function psSingleQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

/**
 * Converts a Windows drive path like `C:\repo\worktree` to a WSL2 mount path `/mnt/c/repo/worktree`.
 * Leaves POSIX paths unchanged.
 * @param {string} inputPath
 * @returns {string}
 */
function toWslPath(inputPath) {
  const value = String(inputPath || '');
  const match = value.match(/^([A-Za-z]):[\\/](.*)$/);
  if (!match) return value.replace(/\\/g, '/');
  return `/mnt/${match[1].toLowerCase()}/${match[2].replace(/\\/g, '/')}`;
}

/**
 * Generates a structured Windows isolation policy spec covering WSL2 namespaces,
 * AppContainer ACLs, Job Object resource caps, cloud metadata denial, and a
 * secret-stripping PowerShell launcher command.
 */
export function generateWindowsPolicy({
  worktreePath,
  allowHosts = [],
  proxyHost = '127.0.0.1',
  proxyPort = null,
  memoryLimitMb = 1024,
  maxProcesses = 64,
  timeoutMs = 15000,
  command = 'node',
  args = [],
} = {}) {
  const normalizedWorktree = String(worktreePath || '');
  const normalizedHosts = Array.isArray(allowHosts)
    ? allowHosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean)
    : [];
  const effectivePort = Number.isInteger(proxyPort) && proxyPort > 0 ? proxyPort : 3128;
  const proxyUrl = `http://${proxyHost}:${effectivePort}`;
  const tempDir = '%LOCALAPPDATA%\\ssanj-sandbox\\tmp';
  const homeDir = '%LOCALAPPDATA%\\ssanj-sandbox\\home';
  const containerName = 'ssanj-code-sandbox-v3';
  const wslWorktree = toWslPath(normalizedWorktree);

  const allowedEnvVars = ['SystemRoot', 'WINDIR', 'COMSPEC', 'PATHEXT', 'PATH', 'LANG', 'HOME', 'USERPROFILE', 'TEMP', 'TMP'];
  const proxyEnvVars = ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'];
  const deniedEnvPatterns = [
    '*_KEY',
    '*_SECRET',
    '*_TOKEN',
    '*PASSWORD*',
    'AWS_*',
    'AZURE_*',
    'GOOGLE_*',
    'GITHUB_*',
    'OPENAI_*',
    'ANTHROPIC_*',
  ];

  const deniedPaths = [
    '%USERPROFILE%\\.ssh',
    '%USERPROFILE%\\.aws',
    '%USERPROFILE%\\.azure',
    '%APPDATA%\\gcloud',
    '%USERPROFILE%\\.kube',
    '%USERPROFILE%\\.npmrc',
    '%USERPROFILE%\\.pypirc',
    '%USERPROFILE%\\.git-credentials',
  ];

  const metadataDeniedIps = ['169.254.169.254', '169.254.170.2', 'fd00:ec2::254'];

  const commandLine = [psSingleQuote(command), ...args.map(psSingleQuote)].join(' ');
  const allowedListPs = allowedEnvVars.map(psSingleQuote).join(',');
  const powershellCommand = [
    '$ErrorActionPreference = \'Stop\';',
    `$keep = @(${allowedListPs});`,
    'Get-ChildItem Env: | Where-Object { $keep -notcontains $_.Name } | ForEach-Object { Remove-Item -LiteralPath ("Env:" + $_.Name) -ErrorAction SilentlyContinue };',
    `$env:HOME = ${psSingleQuote(homeDir)};`,
    `$env:USERPROFILE = ${psSingleQuote(homeDir)};`,
    `$env:TEMP = ${psSingleQuote(tempDir)};`,
    `$env:TMP = ${psSingleQuote(tempDir)};`,
    `$env:HTTP_PROXY = ${psSingleQuote(proxyUrl)};`,
    `$env:HTTPS_PROXY = ${psSingleQuote(proxyUrl)};`,
    `$env:http_proxy = ${psSingleQuote(proxyUrl)};`,
    `$env:https_proxy = ${psSingleQuote(proxyUrl)};`,
    `$env:ALL_PROXY = ${psSingleQuote(proxyUrl)};`,
    `$env:all_proxy = ${psSingleQuote(proxyUrl)};`,
    `Set-Location -LiteralPath ${psSingleQuote(normalizedWorktree)};`,
    `& ${commandLine};`,
  ].join(' ');

  return {
    platform: 'win32',
    version: '3.5.0',
    isolationBackends: ['wsl2-namespaces', 'appcontainer', 'job-object'],
    worktreePath: normalizedWorktree,
    allowHosts: normalizedHosts,
    filesystem: {
      defaultAccess: 'deny',
      readOnlyPaths: ['C:\\Windows\\System32', 'C:\\Program Files\\nodejs'],
      readWritePaths: [normalizedWorktree, tempDir, homeDir],
      deniedPaths,
    },
    network: {
      defaultAction: 'deny',
      egressProxy: {
        host: proxyHost,
        port: effectivePort,
        url: proxyUrl,
      },
      allowHosts: normalizedHosts,
      blockCloudMetadata: true,
      metadataDeniedIps,
      firewallRules: [
        'New-NetFirewallRule -DisplayName "SSANJ-Block-Metadata" -Direction Outbound -RemoteAddress 169.254.169.254,169.254.170.2 -Action Block',
        `New-NetFirewallRule -DisplayName "SSANJ-Allow-Loopback-Proxy" -Direction Outbound -RemoteAddress ${proxyHost} -RemotePort ${effectivePort} -Protocol TCP -Action Allow`,
      ],
    },
    appContainer: {
      name: containerName,
      // Zero network capabilities by default; loopback exemption is scoped exclusively to the local proxy.
      capabilitySids: [],
      loopbackExemption: `CheckNetIsolation LoopbackExempt -a -n=${containerName}`,
      aclCommands: [
        `icacls ${psSingleQuote(normalizedWorktree)} /grant "${containerName}:(OI)(CI)M" /inheritance:r`,
        `icacls ${psSingleQuote(tempDir)} /grant "${containerName}:(OI)(CI)M" /inheritance:r`,
      ],
    },
    jobObject: {
      killOnJobClose: true,
      memoryLimitBytes: Math.max(64, memoryLimitMb) * 1024 * 1024,
      maxActiveProcesses: Math.max(1, maxProcesses),
      timeoutMs: Math.max(1000, timeoutMs),
      uiRestrictions: ['DESKTOP', 'SYSTEMPARAMETERS', 'CLIPBOARD', 'GLOBALATOMS'],
    },
    wsl2: {
      enabled: true,
      worktreeMount: wslWorktree,
      mountOptions: 'ro',
      recommendedLauncher: `wsl.exe --exec unshare -U -r -m -p -f -n --mount-proc /bin/sh -c 'cd "${wslWorktree.replace(/"/g, '\\"')}" && exec "$@"' -- ${command}`,
    },
    envPolicy: {
      stripHostEnvironment: true,
      allowedVars: allowedEnvVars,
      proxyVars: proxyEnvVars,
      deniedPatterns: deniedEnvPatterns,
    },
    powershellCommand,
  };
}
