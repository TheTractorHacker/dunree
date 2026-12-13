#!/usr/bin/env python3

import os
import pwd
import shutil
import signal
import subprocess
import sys
import time

dunree_proc = None
zerotier_proc = None

def getenv(key, default=None):
  return os.environ.get(key, default)

# The Dunree image keeps everything under /opt/dunree (with /opt/zoraxy as a link to it) and the
# program as dunree. An image built from an older Dockerfile only has /opt/zoraxy and zoraxy;
# both layouts work. # legacy-compat
def base_dir(exists=os.path.isdir):
  return "/opt/dunree" if exists("/opt/dunree") else "/opt/zoraxy"

def program(which=shutil.which):
  return "dunree" if which("dunree") else "zoraxy"

def run(command, drop=None):
  extra = {}
  if drop:
    extra = {"user": drop[0], "group": drop[1], "extra_groups": [], "env": dict(os.environ, HOME=drop[2])}
  try:
    subprocess.run(command, check=True, **extra)
  except subprocess.CalledProcessError as e:
    print(f"Command failed: {command} - {e}")
    sys.exit(1)

# The proxy runs as the unprivileged user "dunree" (the image creates it and gives the program the
# right to bind ports 80 and 443). The script itself starts as root only for what needs it:
# update-ca-certificates, taking over the config and plugin folders of a volume that an older
# (root) container filled, and ZeroTier. RUN_AS=root keeps the old behaviour (for example for a
# directly mounted Docker socket that only root can open). ZEROTIER=true also keeps root, because
# ZeroTier's control token in the config folder is only readable by root.
def run_as(env=None, euid=None, lookup=pwd.getpwnam):
  """(uid, gid, home) the proxy should run as, or None to stay as the current user."""
  env = os.environ if env is None else env
  euid = os.geteuid() if euid is None else euid
  if euid != 0:
    return None  # started with `user:` or `--user`: already unprivileged, nothing to switch
  name = env.get("RUN_AS", "dunree").strip() or "dunree"
  if name in ("root", "0"):
    return None
  if env.get("ZEROTIER", "false") == "true":
    print("ZEROTIER=true: Dunree keeps running as root (ZeroTier needs it).")
    return None
  try:
    pw = lookup(name)
  except KeyError:
    print(f"RUN_AS user {name!r} does not exist in this image, staying root.")
    return None
  return pw.pw_uid, pw.pw_gid, pw.pw_dir

def take_over(path, uid, gid, chown=os.chown, walk=os.walk, stat=os.stat):
  """Give a volume folder to uid:gid. The whole tree is only walked when the folder itself belongs to
  someone else (the first start after switching from a root container), so a normal start is instant."""
  try:
    top = stat(path)
  except FileNotFoundError:
    return
  if top.st_uid == uid and top.st_gid == gid:
    return
  print(f"Giving {path} to uid {uid} (one time, files of an older root container)...")
  try:
    chown(path, uid, gid)
    for root, dirs, files in walk(path):
      for n in dirs + files:
        try:
          chown(os.path.join(root, n), uid, gid, follow_symlinks=False)
        except OSError as e:
          print(f"  could not change {os.path.join(root, n)}: {e}")
  except OSError as e:
    print(f"  could not take over {path} ({e}); if Dunree cannot write there, run the container with RUN_AS=root or fix the volume owner.")

def popen(command, drop=None):
  extra = {}
  if drop:
    extra = {"user": drop[0], "group": drop[1], "extra_groups": [], "env": dict(os.environ, HOME=drop[2])}
  proc = subprocess.Popen(command, **extra)
  time.sleep(1)
  # Check for early exits which may indicate crashes or other failures
  if proc.poll() is not None:
    print(f"{command} exited early with code {proc.returncode}")
    raise RuntimeError(f"Failed to start {command}")
  return proc

def cleanup(_signum, _frame):
  print("Shutdown signal received. Cleaning up...")

  global dunree_proc, zerotier_proc

  if dunree_proc and dunree_proc.poll() is None:
    print("Terminating Dunree...")
    dunree_proc.terminate()

  if zerotier_proc and zerotier_proc.poll() is None:
    print("Terminating ZeroTier-One...")
    zerotier_proc.terminate()

  # Wait for Dunree and ZeroTier to cleanly exit
  if dunree_proc:
    try:
      dunree_proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
      dunree_proc.kill()
      dunree_proc.wait()

  if zerotier_proc:
    try:
      zerotier_proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
      zerotier_proc.kill()
      zerotier_proc.wait()

  try:
    os.unlink("/var/lib/zerotier-one")
  except FileNotFoundError:
    pass
  except Exception as e:
    print(f"Failed to unlink ZeroTier socket: {e}")

  sys.exit(0)

def start_zerotier():
  print("Starting ZeroTier...")

  global zerotier_proc

  config_dir = base_dir() + "/config/zerotier/"
  zt_path = "/var/lib/zerotier-one"

  os.makedirs(config_dir, exist_ok=True)

  # Symlink the host mount to the ZeroTier config path
  try:
    os.symlink(config_dir, zt_path, target_is_directory=True)
  except FileExistsError:
    print(f"Symlink {zt_path} already exists, skipping creation.")

  zerotier_proc = popen(["zerotier-one"])

def start_dunree(drop=None):
  print("Starting Dunree...")

  global dunree_proc

  dunree_args = [
    program(),
    f"-autorenew={ getenv('AUTORENEW', '86400') }",
    f"-cfgupgrade={ getenv('CFGUPGRADE', 'true') }",
    f"-db={ getenv('DB', 'auto') }",
    f"-docker={ getenv('DOCKER', 'true') }",
    f"-earlyrenew={ getenv('EARLYRENEW', '30') }",
    f"-enablelog={ getenv('ENABLELOG', 'true') }",
    f"-fastgeoip={ getenv('FASTGEOIP', 'false') }",
    f"-mdns={ getenv('MDNS', 'true') }",
    f"-mdnsname={ getenv('MDNSNAME', "''") }",
    f"-noauth={ getenv('NOAUTH', 'false') }",
    f"-plugin={ getenv('PLUGIN', base_dir() + '/plugin/') }",
    f"-port=:{ getenv('PORT', '8000') }",
    f"-sshlb={ getenv('SSHLB', 'false') }",
    f"-version={ getenv('VERSION', 'false') }",
    f"-webroot={ getenv('WEBROOT', './www') }",
  ]

  dunree_proc = popen(dunree_args, drop)

def main():
  # Register signal handlers to allow clean shutdowns
  signal.signal(signal.SIGTERM, cleanup)
  signal.signal(signal.SIGINT, cleanup)

  print("Updating CA certificates...")
  run(["update-ca-certificates"])

  drop = run_as()
  if drop:
    for d in ("config", "plugin"):
      take_over(base_dir() + "/" + d, drop[0], drop[1])

  if getenv("UPDATE_GEOIP", "false").lower() == "true":
    print("Updating GeoIP data...")
    run([program(), "-update_geoip=true"], drop)

  os.chdir(base_dir() + "/config/")

  if getenv("ZEROTIER", "false") == "true":
    start_zerotier()

  start_dunree(drop)

  signal.pause()

if __name__ == "__main__":
  main()

