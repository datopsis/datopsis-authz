"""Behaviour of .githooks/check-attribution (AGENTS.md "Git conventions")."""
import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / '.githooks' / 'check-attribution'
HUMAN = {'GIT_AUTHOR_NAME': 'Jo Maintainer', 'GIT_AUTHOR_EMAIL': 'jo@example.org',
         'GIT_COMMITTER_NAME': 'Jo Maintainer', 'GIT_COMMITTER_EMAIL': 'jo@example.org'}


class CheckAttribution(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name)
        self.git('init', '-q', '-b', 'main')

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args, env=None):
        full = {**os.environ, **HUMAN, **(env or {})}
        return subprocess.run(['git', *args], cwd=self.repo, env=full, check=True,
                              capture_output=True, text=True).stdout.strip()

    def run_check(self, *args):
        return subprocess.run(['bash', str(SCRIPT), *args], cwd=self.repo,
                              capture_output=True, text=True).returncode

    def commit(self, message, env=None):
        self.git('commit', '-q', '--allow-empty', '-m', message, env=env)
        return self.git('rev-parse', 'HEAD')

    def message_file(self, text):
        path = self.repo / 'msg.txt'
        path.write_text(text, newline='\n')
        return str(path)

    def test_clean_message_passes(self):
        self.assertEqual(self.run_check('message', self.message_file('fix: tidy\n\nPlain body.\n')), 0)

    def test_human_co_author_passes(self):
        text = 'docs: x\n\nCo-authored-by: Sam Person <sam@example.org>\n'
        self.assertEqual(self.run_check('message', self.message_file(text)), 0)

    def test_agent_trailers_and_footers_fail(self):
        for text in ('x\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n',
                     'x\n\nco-authored-by: codex <codex@openai.com>\n',
                     'x\n\nBuilt with [Cloudroom](https://cloudroom.dev)\n',
                     'x\n\nGenerated with [Claude Code](https://claude.com)\n',
                     'x\n\nhttps://claude.ai/code/session_abc\n'):
            with self.subTest(text=text):
                self.assertNotEqual(self.run_check('message', self.message_file(text)), 0)

    def test_git_template_comments_ignored(self):
        text = 'feat: y\n# Co-authored-by: Claude <noreply@anthropic.com>\n'
        self.assertEqual(self.run_check('message', self.message_file(text)), 0)

    def test_ident(self):
        self.assertEqual(self.run_check('ident', 'Jo Maintainer <jo@example.org>', 'author'), 0)
        self.assertNotEqual(self.run_check('ident', 'Claude <noreply@anthropic.com>', 'author'), 0)

    def test_range_and_commit(self):
        base = self.commit('chore: base')
        good = self.commit('feat: good')
        self.assertEqual(self.run_check('range', base, good), 0)
        self.assertEqual(self.run_check('range', '0' * 40, good), 0)
        bad = self.commit('feat: bad', env={'GIT_AUTHOR_NAME': 'codex', 'GIT_AUTHOR_EMAIL': 'bot@openai.com'})
        self.assertNotEqual(self.run_check('commit', bad), 0)
        self.assertNotEqual(self.run_check('range', base, bad), 0)


if __name__ == '__main__':
    unittest.main()
