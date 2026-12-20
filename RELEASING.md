# Publish OnionPilot on GitHub

The archive contains a single folder called `onionpilot`. Open it. The repository root should contain `README.md` beside `onionpilot.py`, alongside the `docs`, `examples`, `tests` and `.github` folders. The HTML guide is a separate offline copy for the maintainer.

## Prepare a public repository

1. Sign in to GitHub. Open [Create a new repository](https://github.com/new).
2. Select your account and enter **OnionPilot**. Choose **Public** once the contents have been reviewed.
3. Use this description if you like.

> Selective Tor routing for 3X-UI on one VPS. Edit domains in the terminal, check the Singapore exit and roll back changes.

4. Leave the README, .gitignore and license choices empty. The kit already supplies the first two. MARII has chosen to leave the code unlicensed.
5. Select **Create repository**. Copy the HTTPS repository URL.

Suggested topics include `3x-ui`, `xray`, `tor`, `vless`, `python`, `linux` and `routing`.

## Upload with Git on Windows

Use this method to include the dotfiles and GitHub Actions workflow. Install [Git for Windows](https://git-scm.com/download/win) if needed. Extract the ZIP, open the **onionpilot** folder in File Explorer and select **Open in Terminal**. Use PowerShell. Run the first block and review the list before committing.

```powershell
git init -b main
git add -- .gitignore .github/workflows/test.yml README.md RELEASING.md TESTING.md onionpilot.py domains.example.txt docs/screenshots/*.png examples/*.json tests/*.py
git diff --cached --check
git diff --cached --stat
git status --short
```

There should be only public source, three example JSON files, docs, nine PNGs, tests and the two Git configuration files. Use a clean extraction. Avoid staging database files, server configurations, logs, credentials, panel URLs, screenshots from a real admin session or personal domain lists. A Git ignore file cannot protect secrets already committed.

If Git asks for an identity, set the name and verified email you want displayed on commits. GitHub offers a private no-reply address in **Settings → Emails**.

Replace `YOUR_USER` with your account name. Use this block only for a new, empty remote. Sign in through Git’s browser prompt when asked.

```powershell
git commit -m "Release OnionPilot 1.0.0-rc3"
git remote add origin https://github.com/YOUR_USER/OnionPilot.git
git push -u origin main
```

For an existing repository, clone it, create a branch with `git switch -c release-rc3` and copy the reviewed files into that checkout. Remove obsolete screenshots from earlier versions after checking them. Review, commit, push with `git push -u origin release-rc3` and open a pull request. Avoid force-pushing over existing history.

## Upload with a browser

1. On an empty repository, select **uploading an existing file**. Otherwise use **Add file → Upload files**.
2. Drag the **contents** of the extracted folder. Upload the directories with their contents so image links keep working.
3. Check the file list. Include `.gitignore` and `.github/workflows/test.yml`. If hidden files are missing, use Git or create them individually with **Add file → Create new file** and their full relative paths.
4. Enter the commit message, choose the correct branch, then select **Commit changes**. Review any prompts about the workflow file. Git handles the complete directory tree most reliably.

## Verify the public page

- The front page shows the banner and menu. The README links to all nine images, including the test report image on its own page.
- The `examples` folder contains `outbound.json`, `sniffing.json` and `rules.json`. Only the Tor test domain is listed in the example rules.
- Open **Actions → Offline installer tests**. The workflow runs on Ubuntu. It exercises simulated services and the terminal. The optional local Xray and Tor binaries are not bundled.
- Follow [Test report](TESTING.md) for live checks on a disposable host. Keep the release marked as a candidate until the real service lifecycle has passed.
- Under **Releases → Draft a new release**, create the tag `v1.0.0-rc3` against the reviewed commit. Use **OnionPilot 1.0.0-rc3** as the title, check **Set as a pre-release** and review the notes before publishing. GitHub creates a source archive automatically. The reviewed standalone `onionpilot.py` can also be attached.

## Suggested release notes

**OnionPilot 1.0.0-rc3 by MARII**

- Start in a clear, full-screen terminal with a compact menu.
- Press Enter for each domain and Ctrl+S to save the batch. Type `:save` if needed.
- Keep setup messages short and review the activity log from the menu.
- Check existing manual rules before adopting them. Preserve the previous configuration for rollback.
- Export scoped routing rules, a SOCKS outbound and sniffing settings for manual review.

The release includes offline regression tests, local Xray routing tests and Tor configuration validation. A live AU test confirmed Singapore routing with Tor-only setup and existing panel rules. Full installation rolled back during a panel restart. Use independent console access. Reboot persistence remains unverified.

[GitHub file upload guide](https://docs.github.com/en/repositories/working-with-files/managing-files/adding-a-file-to-a-repository) · [Adding local code with Git](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github) · [Managing releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)
