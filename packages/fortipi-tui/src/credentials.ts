import { execFile } from "node:child_process";
import { constants } from "node:fs";
import { lstat, mkdir, open } from "node:fs/promises";
import { userInfo } from "node:os";
import { dirname, resolve, win32 } from "node:path";
import { promisify } from "node:util";
import { FortiPiError } from "fortipi-client/node";

const execute = promisify(execFile);
/** Only platform-essential environment is inherited by helper processes. */
export function helperEnvironment(): NodeJS.ProcessEnv {
  const result: NodeJS.ProcessEnv = {};
  for (const key of [
    "PATH",
    "Path",
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "LANG",
  ])
    if (process.env[key]) result[key] = process.env[key];
  return result;
}
/** Guard executable and module lookup independently of the caller's PATH. */
export function windowsAclHelper(
  systemRoot = process.env.SystemRoot,
  userHome = userInfo().homedir,
): { executable: string; env: NodeJS.ProcessEnv } {
  if (!systemRoot || !/^[a-z]:\\windows$/i.test(systemRoot) || !win32.isAbsolute(userHome))
    throw new FortiPiError("unsafe_credential_permissions");
  const psHome = win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0"),
    local = win32.join(userHome, "AppData", "Local");
  return {
    executable: win32.join(psHome, "powershell.exe"),
    env: {
      SystemRoot: systemRoot,
      WINDIR: systemRoot,
      USERPROFILE: userHome,
      LOCALAPPDATA: local,
      APPDATA: win32.join(userHome, "AppData", "Roaming"),
      TEMP: win32.join(local, "Temp"),
      TMP: win32.join(local, "Temp"),
      PATH: [win32.join(systemRoot, "System32"), systemRoot, psHome].join(";"),
      PSModulePath: win32.join(psHome, "Modules"),
    },
  };
}
async function windowsPermissions(path: string, protect = false): Promise<void> {
  // Only this nonsecret path is supplied through an isolated helper environment.
  const script =
    "$ErrorActionPreference='Stop';$p=$env:FORTIPI_ACL_TARGET;" +
    "$attributes=[IO.File]::GetAttributes($p);if($attributes -band [IO.FileAttributes]::ReparsePoint){throw 'link'};" +
    "$directory=($attributes -band [IO.FileAttributes]::Directory) -ne 0;" +
    "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;" +
    (protect
      ? "$a=if($directory){[Security.AccessControl.DirectorySecurity]::new()}else{[Security.AccessControl.FileSecurity]::new()};" +
        "$a.SetOwner($sid);$a.SetAccessRuleProtection($true,$false);" +
        "$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'));" +
        "if($directory){[IO.Directory]::SetAccessControl($p,$a)}else{[IO.File]::SetAccessControl($p,$a)};"
      : "") +
    "$a=if($directory){[IO.Directory]::GetAccessControl($p,[Security.AccessControl.AccessControlSections]'Owner,Access')}else{[IO.File]::GetAccessControl($p,[Security.AccessControl.AccessControlSections]'Owner,Access')};" +
    "$allowed=@($sid.Value,'S-1-5-18','S-1-5-32-544');" +
    "if($allowed -notcontains $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -or !$a.AreAccessRulesProtected){throw 'owner'};" +
    "$rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if(!$rules.Count){throw 'empty'};" +
    "foreach($rule in $rules){if($rule.AccessControlType -eq 'Allow' -and $allowed -notcontains $rule.IdentityReference.Value){throw 'grant'}};";
  try {
    const helper = windowsAclHelper();
    const pending = execute(
      helper.executable,
      ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
      {
        timeout: 3000,
        maxBuffer: 16384,
        windowsHide: true,
        env: { ...helper.env, FORTIPI_ACL_TARGET: path },
      },
    );
    pending.child.stdin?.on("error", () => undefined);
    pending.child.stdin?.end();
    await pending;
  } catch {
    throw new FortiPiError("unsafe_credential_permissions");
  }
}
export async function checkProtected(path: string, directory = false): Promise<void> {
  const info = await lstat(path);
  if (
    info.isSymbolicLink() ||
    (directory ? !info.isDirectory() : !info.isFile()) ||
    (!directory && info.nlink !== 1)
  )
    throw new FortiPiError("unsafe_credential_file");
  if (process.platform === "win32") await windowsPermissions(path);
  else if (info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0)
    throw new FortiPiError("unsafe_credential_permissions");
}
export async function protectDirectory(path: string): Promise<void> {
  await mkdir(path, { recursive: true, mode: 0o700 });
  if (process.platform === "win32") await windowsPermissions(path, true);
  await checkProtected(path, true);
}
export async function readProtected(path: string): Promise<string> {
  path = resolve(path);
  await checkProtected(dirname(path), true);
  await checkProtected(path);
  const before = await lstat(path);
  const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const info = await file.stat();
    if (info.ino !== before.ino || info.dev !== before.dev || info.size > 65536 || !info.isFile())
      throw new FortiPiError("unsafe_credential_file");
    const buffer = Buffer.alloc(65537);
    const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
    if (bytesRead > 65536) throw new FortiPiError("unsafe_credential_file");
    return buffer.subarray(0, bytesRead).toString("utf8");
  } finally {
    await file.close();
  }
}
export async function writeProtected(path: string, value: string): Promise<void> {
  await checkProtected(dirname(path), true);
  const file = await open(
    path,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
    0o600,
  );
  try {
    if (process.platform === "win32") await windowsPermissions(path, true);
    await file.writeFile(value);
    await file.sync();
  } finally {
    await file.close();
  }
}
export async function applicationCredential(path: string, endpoint: string): Promise<string> {
  let value: unknown;
  try {
    value = JSON.parse(await readProtected(path));
  } catch {
    throw new FortiPiError("invalid_credential_file");
  }
  const credential = value as {
    version?: unknown;
    endpoint?: unknown;
    role?: unknown;
    token?: unknown;
  };
  if (
    credential.version !== 1 ||
    credential.endpoint !== endpoint ||
    credential.role !== "client" ||
    typeof credential.token !== "string" ||
    !credential.token ||
    credential.token.length > 16384 ||
    /[\r\n]/.test(credential.token)
  )
    throw new FortiPiError("invalid_application_credential");
  return credential.token;
}
