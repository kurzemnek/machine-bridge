import fcntl
import importlib.util
from pathlib import Path
import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('bridge_deploy_ssh', Path(__file__).parents[1]/'deploy/ssh_access.py')
ssh = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ssh)


def forced_command(line):
    """Decode the authorized_keys double-quoted command value, not a shell."""
    text=line.decode('utf-8')
    start=text.index('command="')+len('command="')
    result=[]
    index=start
    while index<len(text):
        char=text[index]
        if char=='\\':
            index+=1
            result.append(text[index])
        elif char=='"':
            return ''.join(result),text[index+1:]
        else:
            result.append(char)
        index+=1
    raise AssertionError('unclosed command option')


@unittest.skipUnless(shutil.which('ssh-keygen'), 'OpenSSH ssh-keygen is unavailable')
class CloudSSHTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.parent=Path(self.temporary.name)
        self.prefix=self.parent/'cloud'
        self.prefix.mkdir(mode=0o700)
        self.sshdir=self.parent/'authorized-test-only'
        self.sshdir.mkdir(mode=0o700)
        self.authorized=self.sshdir/'authorized_keys'

    def command(self,prefix=None):
        prefix=self.prefix if prefix is None else prefix
        return ['python3',str(prefix/'cloud_control.py'),'--prefix',str(prefix),'mcp']

    def assertClean(self):
        self.assertEqual(list(self.prefix.glob('.analyst-key-*')),[])
        self.assertEqual(list(self.sshdir.glob('.authorized-*')),[])

    def test_real_keygen_permissions_and_restricted_forced_command(self):
        result=ssh.prepare_access(self.prefix,self.command())
        self.assertEqual(result,{'ok':True,'key_type':'ed25519','forced_command':True,'authorized':False,'authorization_added':False})
        self.assertEqual({p.name for p in self.prefix.iterdir()},set(ssh._NAMES))
        for path in self.prefix.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            self.assertEqual(path.stat().st_nlink,1)
        public=(self.prefix/'analyst-access.pub').read_text().strip()
        line=(self.prefix/'authorized-key.txt').read_bytes()
        self.assertTrue(line.startswith(b'restrict,command="'))
        command,suffix=forced_command(line)
        self.assertEqual(shlex.split(command),self.command())
        self.assertTrue(suffix.startswith(',no-agent-forwarding,no-port-forwarding,no-pty,no-user-rc,no-X11-forwarding '))
        self.assertTrue(line.endswith((public+'\n').encode()))
        self.assertNotIn(b'SSH_ORIGINAL_COMMAND',line)
        result=subprocess.run(['ssh-keygen','-y','-P','','-f',str(self.prefix/'analyst-access')],capture_output=True,check=False,timeout=10)
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout.decode().split()[:2],public.split()[:2])
        self.assertFalse(self.authorized.exists())
        self.assertClean()

    def test_spaces_single_quotes_double_quotes_and_backslashes_roundtrip(self):
        prefix=self.parent/'cloud space \'single\' "double" \\slash'
        prefix.mkdir(mode=0o700)
        command=self.command(prefix)
        ssh.prepare_access(prefix,command)
        actual,_=forced_command((prefix/'authorized-key.txt').read_bytes())
        self.assertEqual(shlex.split(actual),command)
        self.assertIn('\\"',(prefix/'authorized-key.txt').read_text())
        self.assertIn('\\\\',(prefix/'authorized-key.txt').read_text())
        public_fingerprint=subprocess.run(['ssh-keygen','-l','-f',str(prefix/'analyst-access.pub')],capture_output=True,check=False,timeout=10)
        restricted_fingerprint=subprocess.run(['ssh-keygen','-l','-f',str(prefix/'authorized-key.txt')],capture_output=True,check=False,timeout=10)
        self.assertEqual(public_fingerprint.returncode,0)
        self.assertEqual(restricted_fingerprint.returncode,0)
        self.assertEqual(public_fingerprint.stdout,restricted_fingerprint.stdout)

    def test_existing_generated_files_or_symlinks_are_never_overwritten(self):
        for name in ssh._NAMES:
            path=self.prefix/name
            path.write_text('sentinel');path.chmod(0o600)
            with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_exists$'):
                ssh.prepare_access(self.prefix,self.command())
            self.assertEqual(path.read_text(),'sentinel')
            path.unlink()
        path=self.prefix/'analyst-access'
        path.symlink_to(self.parent/'nonexistent')
        with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_exists$'):
            ssh.prepare_access(self.prefix,self.command())
        self.assertTrue(path.is_symlink())
        self.assertClean()

    def test_loose_prefix_and_symlink_ancestors_rejected_without_chmod(self):
        self.prefix.chmod(0o755)
        with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_invalid$'):
            ssh.prepare_access(self.prefix,self.command())
        self.assertEqual(stat.S_IMODE(self.prefix.stat().st_mode),0o755)
        self.assertEqual(list(self.prefix.iterdir()),[])
        self.prefix.chmod(0o700)
        alias=self.parent/'alias'
        alias.symlink_to(self.prefix,target_is_directory=True)
        with self.assertRaises(ssh.CloudSSHError):
            ssh.prepare_access(alias,self.command(alias))
        nested=self.prefix/'nested';nested.mkdir(mode=0o700)
        with self.assertRaises(ssh.CloudSSHError):
            ssh.prepare_access(alias/'nested',self.command(alias/'nested'))
        self.assertEqual(list(nested.iterdir()),[])

    def test_newlines_controls_and_invalid_commands_fail_before_keygen(self):
        for command in [[],['python3','bad\ncommand'],['python3','bad\rcommand'],['python3','bad\x00command'],['python3','bad\x1bcommand'],['python3','bad\u202ecommand'],['python3',1],['python3',''],['x'*5000]]:
            with self.subTest(command=type(command).__name__), patch.object(ssh.subprocess,'run',side_effect=AssertionError('must not run')):
                with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_invalid$'):
                    ssh.prepare_access(self.prefix,command)
        bad=self.parent/'bad\npath';bad.mkdir(mode=0o700)
        with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_invalid$'):
            ssh.prepare_access(bad,self.command(bad))
        self.assertEqual(list(self.prefix.iterdir()),[])

    def test_explicit_append_preserves_existing_keys_and_is_idempotent(self):
        existing=b'ssh-ed25519 AAAATEST existing-test-only-comment\n'
        self.authorized.write_bytes(existing);self.authorized.chmod(0o600)
        result=ssh.prepare_access(self.prefix,self.command(),authorized_keys=self.authorized)
        self.assertTrue(result['authorized'])
        self.assertTrue(result['authorization_added'])
        line=(self.prefix/'authorized-key.txt').read_bytes()
        self.assertEqual(self.authorized.read_bytes(),existing+line)
        before=self.authorized.stat().st_mtime_ns
        self.assertFalse(ssh._append_authorized(self.authorized,line))
        self.assertEqual(self.authorized.read_bytes(),existing+line)
        self.assertEqual(self.authorized.stat().st_mtime_ns,before)
        self.assertEqual(stat.S_IMODE(self.authorized.stat().st_mode),0o600)
        self.assertClean()

    def test_explicit_append_can_create_new_file_and_preserve_missing_newline(self):
        ssh.prepare_access(self.prefix,self.command())
        line=(self.prefix/'authorized-key.txt').read_bytes()
        self.assertTrue(ssh._append_authorized(self.authorized,line))
        self.assertEqual(self.authorized.read_bytes(),line)
        self.authorized.write_bytes(b'existing-without-newline')
        self.assertTrue(ssh._append_authorized(self.authorized,line))
        self.assertEqual(self.authorized.read_bytes(),b'existing-without-newline\n'+line)
        self.assertClean()

    def test_authorized_symlink_hardlink_loose_file_or_parent_refused(self):
        target=self.sshdir/'target'
        target.write_bytes(b'untouched');target.chmod(0o600)
        self.authorized.symlink_to(target)
        with self.assertRaises(ssh.CloudSSHError):
            ssh.prepare_access(self.prefix,self.command(),authorized_keys=self.authorized)
        self.assertEqual(target.read_bytes(),b'untouched')
        self.assertEqual(list(self.prefix.iterdir()),[])
        self.authorized.unlink()
        os.link(target,self.authorized)
        with self.assertRaises(ssh.CloudSSHError):
            ssh.prepare_access(self.prefix,self.command(),authorized_keys=self.authorized)
        self.assertEqual(target.read_bytes(),b'untouched')
        self.authorized.unlink()
        self.authorized.write_bytes(b'keep');self.authorized.chmod(0o644)
        with self.assertRaises(ssh.CloudSSHError):
            ssh.prepare_access(self.prefix,self.command(),authorized_keys=self.authorized)
        self.assertEqual(self.authorized.read_bytes(),b'keep')
        self.assertEqual(stat.S_IMODE(self.authorized.stat().st_mode),0o644)
        self.authorized.chmod(0o600);self.sshdir.chmod(0o755)
        with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_invalid$'):
            ssh.prepare_access(self.prefix,self.command(),authorized_keys=self.authorized)
        self.assertEqual(stat.S_IMODE(self.sshdir.stat().st_mode),0o755)
        self.assertEqual(list(self.prefix.iterdir()),[])
        self.assertClean()

    def test_append_limit_busy_and_publication_failure_leave_old_file(self):
        ssh.prepare_access(self.prefix,self.command())
        line=(self.prefix/'authorized-key.txt').read_bytes()
        self.authorized.write_bytes(b'keep');self.authorized.chmod(0o600)
        with patch.object(ssh.os,'replace',side_effect=OSError('RAW_SECRET')):
            with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_authorization_failed$'):
                ssh._append_authorized(self.authorized,line)
        self.assertEqual(self.authorized.read_bytes(),b'keep')
        self.assertClean()
        lock=self.sshdir/'.machine-bridge-authorized.lock'
        descriptor=os.open(lock,os.O_RDWR)
        try:
            fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_busy$'):
                ssh._append_authorized(self.authorized,line)
        finally:
            os.close(descriptor)
        self.assertEqual(self.authorized.read_bytes(),b'keep')
        self.authorized.write_bytes(b'X'*ssh.MAX_AUTHORIZED_BYTES)
        with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_authorization_invalid$'):
            ssh._append_authorized(self.authorized,line)
        self.assertEqual(self.authorized.stat().st_size,ssh.MAX_AUTHORIZED_BYTES)

    def test_keygen_error_is_safe_and_cleans_partial_files(self):
        error=subprocess.CompletedProcess([],1,stdout=b'RAW_PRIVATE_KEY',stderr=b'RAW_SECRET_ERROR')
        with patch.object(ssh.subprocess,'run',return_value=error):
            with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_keygen_failed$'):
                ssh.prepare_access(self.prefix,self.command())
        self.assertEqual(list(self.prefix.iterdir()),[])
        self.assertClean()

    def test_optional_authorization_failure_rolls_back_generated_files(self):
        self.authorized.write_bytes(b'unchanged');self.authorized.chmod(0o600)
        with patch.object(ssh.os,'replace',side_effect=OSError('RAW_SECRET_KEY')):
            with self.assertRaisesRegex(ssh.CloudSSHError,'^cloud_ssh_authorization_failed$'):
                ssh.prepare_access(self.prefix,self.command(),authorized_keys=self.authorized)
        self.assertEqual(self.authorized.read_bytes(),b'unchanged')
        self.assertEqual(list(self.prefix.iterdir()),[])
        self.assertClean()


if __name__=='__main__':
    unittest.main()
