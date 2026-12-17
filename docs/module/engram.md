# Backup and Restore

Backup and Restore keeps an encrypted backup of your CortexKit data and helps you get it back. Once a day it copies each module's data, your CortexKit settings folder and the project files you choose. With cloud backup on, it encrypts everything on this computer and uploads it. Without it, nothing leaves this computer. It also saves your Fonsos' session history, which lets a Fonso move to another computer or into an archive file.

## What it does

### Daily backups of module data

Each module tells Backup and Restore which of its data to back up. Backup and Restore reads that data while the modules keep running. By default, a new backup is due once the last capture is 24 hours old. Set a preferred local time with [`backupHour`](#backuphour). Data a module marks as rebuildable or device-only is left out. Backup and Restore's own database is rebuildable, so it is not backed up.

If a module's backup list is rejected, the new backup carries that module's earlier copy, and every other module is backed up as usual.

### Your CortexKit settings folder

Every backup includes your CortexKit settings folder. By default that is `~/.config/cortexkit` on macOS and Linux and `%APPDATA%\cortexkit` on Windows. If the folder doesn't exist, the rest of the backup still runs. Links inside the folder are skipped and reported.

### Project folders you opt in

A project's files are backed up only when its folder has a `.engram` file at the root. In a git checkout, git must track that file. A folder without one is never in the nightly backup. Only projects that Agents and Projects currently lists are included.

The `.engram` file is a UTF-8 list of what to include:

- Write one file or folder per line, relative to the root of the checkout.
- A trailing `/` means the line must name a folder. Without it, a file or a folder is fine.
- Folders are included with everything inside them.
- `#` starts a comment. Blank lines and spaces around a path are ignored.

These are refused: wildcards (`*`, `?`, `[`), lines starting with `!`, absolute paths, `..`, anything inside `.git`, and `.engram` itself. One bad line rejects the whole list for that project, so a typo can't quietly back up less than you meant. Linked folders in a listed path also reject that project. Links inside an included folder are skipped and reported.

For example:

```
# Notes and designs for this project
notes/
design/mockups/
TODO.md
```

A listed path that doesn't exist is noted at backup time. A missing checkout is skipped, and its earlier backups are kept.

### Restoring beside your live data

A restore never writes module data over the live copy. It places the restored files beside the live data, and the module that owns them imports them. Some restores need several modules, such as one Fonso's session held by more than one module. The `restoreKinds` setting names the modules for each kind and the order they import in.

Project files can go back to their original checkout, if Agents and Projects still lists it, or to a folder you choose.

### Fonso session history

Modules save their Fonsos' conversation logs through Backup and Restore. Each log is written on this computer first. With cloud backup on, new history uploads about every five minutes.

That history is what lets a Fonso move between your computers. Agents and Projects runs the move. It travels as encrypted data through CortexKit's shared storage, not through your backup account, so it works with or without cloud backup.

Fonso archive files use the same history. Archiving writes one encrypted `.ckagent` file on this computer and checks it before the Fonso stops writing there. You can restore an archive on this computer or another one.

### Without a cloud backup account

Without cloud backup, no backup leaves this computer. Session history is still saved here, Fonsos can still move between computers, and you can still write and restore archive files. On a computer without a cloud backup account, archive files are protected by a password you enter.

## How to use it

### Turn on cloud backup

Turning on cloud backup needs the person at the computer to confirm. It uses your CortexKit account and a storage size you choose. Uploads also need the cloud backup address in the `workerUrl` setting.

Create a recovery key in the Credential Vault before turning on cloud backup. Your vault's recovery key protects the cloud recovery copy, which is created with the first upload. Backup and Restore does not issue a separate code for cloud setup.

### Add a second computer

Adding a computer links it to the same backup account. You need both computers, but you don't need to enter your vault's recovery key.

1. On the new computer, start a request with your backup account ID. Copy the request to a computer that already backs up.
2. On that computer, answer the request and copy the answer back to the new computer.
3. Both computers now show a short code. Check that the codes match.
4. Approve on the computer that already backs up. A person must confirm at that computer.
5. Copy the approval to the new computer and finish there. A person must confirm at this computer too.

If another account change displaced the approved join, start a new challenge and compare the new short code before approving again. Do not retry the displaced challenge.

### Move existing backups to your vault's recovery key

If your backups still use a separate backup recovery code, update every enrolled computer and create a recovery key in the Credential Vault. Then request the move (`engram.recovery_move`) and approve it at this computer. The move replaces the recovery copy, not the backup keys. The old code stops working, but your other computers keep backing up without joining again.

Removing a computer normally rotates the backup keys. On an unmoved account that has a vault recovery key, approving the rotation also moves backup recovery to the vault. If that account has no vault recovery key yet, it can still remove a computer and receive a replacement legacy code. Explicitly removing a computer without rotating leaves the recovery copy unchanged and the removed computer may still hold the old backup keys.

### Recover after losing every computer

On a new computer, use `ck auth recover` with your CortexKit account and the vault's recovery key (the recovery words or the password-protected key file). It passes a derived key to `engram.recover`, which recovers access and gives the new computer its own operational key in one confirmed call. A separate confirmed restore puts the selected vault entries into a private folder. You can then restore the rest of your backups normally. Recovery does not remove other computers; revoke any you no longer control.

If your backups have not moved yet, `engram.recover` still accepts the old backup recovery code instead of a derived key. If another of your computers rotates keys during recovery, recovery stops. Add this computer from that computer instead.

### Check backup status

Run `ck health engram --verbose`. Its summary is one line, such as "Backed up 3 hours ago.", followed by detail. The sentences you may see are listed under [Troubleshooting](#troubleshooting).

### Restore

Choose a backup, or use the newest, and choose what to restore. A trial run prepares the restore without changing anything and needs no confirmation. A real restore needs the person at the computer to confirm.

When a restore replaces files, it keeps the originals for seven days unless you ask it not to.

### Fonso archive files

The Alfonso desktop app lists your Fonso archive files. It can also copy, import and delete them. Each file shows whether this computer can open it. A file you have restored before is marked, and you can still restore it again.

Archive files are not part of the cloud backup. To keep one safe from losing this computer, save a copy somewhere else.

## Features

### On every system

Backups keep each file's contents and permissions. They do not keep owners, groups, access-control lists, extended attributes or alternate data streams. Backup and Restore doesn't report these losses file by file.

Actions that change or expose your backups ask the person at the computer to confirm first. The CortexKit daemon asks you to confirm at this computer: Touch ID or your password on macOS, Windows Hello on Windows, polkit on Linux. If none can ask, the action is refused. One action asks once: resuming a wipe or purge you already approved doesn't ask again.

### macOS

- File permission bits are restored. Special bits (set-user-ID, set-group-ID and sticky) are dropped on restore and listed in the restore report.
- Backup and Restore doesn't check for a metered network on macOS, so uploads treat every network as unmetered.

### Linux

- File permission bits are restored as on macOS.
- Backup and Restore asks NetworkManager whether the network is metered. The `meteredUploadOptin` setting has an effect only on Linux.

### Windows

- Windows keeps no executable bit. A file is backed up as read-only or writable, and restored the same way.
- Files that are reparse points, such as OneDrive placeholders, are skipped and not read. The backup report does not list them.
- Names Windows can't hold, such as reserved device names, names ending in a dot or space, or names with `<>:"|?*`, are skipped at backup and reported. A backup from another system that holds such a name can't be restored on Windows. Restore the other parts with a path filter.
- Links are restored as placeholder files, not real links.
- Restores to network drives, shared folders or `subst` drives are refused.
- Restores under paths longer than about 248 characters fail.
- If another program holds a file open, the restore stops before changing that file. Close the program and run the restore again.
- Backup and Restore's private folders are readable only by you.
- Backup and Restore doesn't check for a metered network on Windows, so uploads treat every network as unmetered.

## Security

### Encryption

Everything is encrypted on this computer before it uploads. Each piece of data gets its own key, made from a backup master key that only your computers hold. The cloud stores encrypted data and checks its structure. It holds no keys and has no way to decrypt your data.

### Where keys live

Your backup keys are stored in the Credential Vault. The rest of the setup, such as account and computer IDs, is in a file only you can read, in the data folder. That file is never included in a backup.

### The recovery copy

The cloud keeps an encrypted recovery copy of your backup keys. The Credential Vault derives the key that locks it; Backup and Restore never sees the recovery words or stores the derived key. If you replace your vault's recovery key, the computer that last matched the cloud copy renews it when it detects the change. On other computers, import the new recovery key when health says the keys differ.

### Actions that need the person at the computer

These actions ask the person at the computer to confirm before they start:

- turning on backup or moving an existing account to the vault's recovery key
- recovery after losing every computer
- adding a computer, on both computers
- removing a computer
- leaving the backup account on this computer, which deletes local keys and staged backups
- purging the backup account and all cloud backups
- wiping cloud backups for a fresh start
- changing retention or the storage limit
- exporting a backup with its encrypted recovery copy
- releasing old backups
- restoring, except a trial run
- recording retired backup history by hand, and two repair steps for stuck session uploads

Checking status, running a backup, checking a backup and normal session saving need no confirmation.

If another computer removed this one, sign in with the backup account again before leaving locally. Backup and Restore verifies the removal before it asks you to confirm local erasure. This does not purge the backup account or remove local session history. If this computer is still enrolled, signing in alone does not permit the erasure.

An export prefers the account's current encrypted recovery copy even for an older backup. If the cloud is unavailable and a usable local recovery copy exists, it can use that copy instead. Check the recovery copy listed in the export result rather than assuming it matches the date or keys of the backup you selected.

### What it stores on this computer

Backup and Restore keeps its data in one folder by default:

- macOS and Linux: `~/.local/share/cortexkit/engram`, or `$XDG_DATA_HOME/cortexkit/engram` if you set it
- Windows: `%LOCALAPPDATA%\cortexkit\engram`

The folder holds the local database (`store.db`), the setup file (`keystore.json`) and the `archives` folder for Fonso archive files. The setup file must stay readable only by you. If it isn't, Backup and Restore refuses to load it.

### Retention

You choose how many recent backups to keep for each computer and, if you like, a number of days. A backup stays while it is among that many newest, or while it is younger than that many days. The newest backup of each computer always stays. Until you set a policy, the cloud keeps every backup.

A backup that falls outside the policy is set aside for two days and then retired. A restore can start during those two days, and a backup is not retired while a restore is using it. The daily cleanup deletes its data later, once it has seen the data unused twice and at least 48 hours and 8 minutes have passed since the first sighting.

A backup also keeps the last copy of anything that later stopped being backed up, such as data from a removed computer. Releasing old backups drops that hold. The data is deleted after normal retention and a grace period. Other backups that still use the same data keep it.

### Known limits

- Owners, access-control lists, extended attributes and alternate data streams are not backed up.
- If backups can't upload, at most three wait on this computer. After that, new backups pause until those upload.
- After three failed backups in a row with nothing changed, backups pause until something changes, such as an update, a setting or a module's data.
- One backup holds at most 65,536 pieces of data. When project files push it over, the largest project entries are left out first, and the health summary names them. Module data is never left out. If module data alone is over the limit, the backup fails.
- Archive files are not part of the cloud backup.

## Settings

You can change these settings in the CortexKit desktop app's Settings screen, or in the settings file. The file is `cortexkit/engram.jsonc` in your config folder:

- macOS and Linux: `~/.config/cortexkit/engram.jsonc`, or under `$XDG_CONFIG_HOME` if you set it
- Windows: `%APPDATA%\cortexkit\engram.jsonc`

Every setting applies live, with no restart. If a change is invalid, Backup and Restore keeps using the last valid settings and reports the problem in its health summary.

### `/workerUrl`

The address of the cloud backup service this computer uploads to. Leaving it empty removes the cloud target but does not unenroll this computer. An enrolled session needs a writer lease: time-limited permission from the cloud for this computer to write the session. Clearing the address can block writes that need to obtain or renew that permission. Fonso moves and archive files do not use this address for transport.

Use an absolute HTTPS URL with a host. Plain HTTP is accepted only with the host `localhost`, `127.0.0.1` or `[::1]`, for local testing. The URL cannot contain a query or a fragment. Trailing slashes are removed when the address is used.

Default: empty. Applies live.

### `/meteredUploadOptin`

Whether scheduled uploads may run on a metered network, such as a phone hotspot. When it's off, backups are still made on this computer and upload once you're on an unmetered network. This setting applies only on Linux and Windows, where Backup and Restore checks for metered networks.

Default: `false`. Applies live.

### `/backupHour`

Optional integer from `0` to `23`, in this computer's local time. For example,
`"backupHour": 2` prefers the hour from 02:00 to 03:00. The scheduler checks
every five minutes and starts at the first check in that hour when at least
12 hours have passed since the last full capture. At 36 hours, a capture is
due regardless of the hour. This also covers a day when a daylight-saving
clock change skips the preferred hour.

Changes take effect without restarting. Remove the setting to return to the
24-hour schedule. Scheduled backups still respect a pause and the usual
safety checks.

### `/restoreKinds`

The kinds of multi-module restore this computer knows, such as restoring one Fonso's session. Each entry names a kind and the modules that take part. A restore of a kind that isn't listed is refused.

Default: an empty list. Applies live.

### `/restoreKinds/kind`

The name of the restore kind. It must not be empty, and each name can appear only once.

Default: none. Every entry must set it. Applies live.

### `/restoreKinds/participants`

The modules that take part in this kind of restore, in the order they import. Each entry is one module. The list needs at least one entry.

Default: none. Every entry must set it. Applies live.

### `/restoreKinds/participants/module`

The ID of the module that takes part. It must not be empty.

Default: none. Every entry must set it. Applies live.

### `/restoreKinds/participants/paths`

Optional. The files this module owns in a backup, as relative paths. A path may contain `{id}`, which stands for the item being restored. Use `/` as the separator on every system. Paths cannot be empty, absolute, or contain a `..` or empty component. If you set the list, it must not be empty.

Default: not set. Applies live.

### `/restoreKinds/participants/source`

Optional. The relative path the module imports from. It follows the same `/` separator and template rules as `paths`.

Default: not set. Applies live.

## Commands

Backup and Restore has no `ck` commands of its own.

## Troubleshooting

`ck doctor` checks that its program is installed and that it runs healthy. For detail, run `ck health engram --verbose`.

The health summary is one line. It may show these sentences:

- **"Backed up 3 hours ago."** Everything is working.
- **"Starting up: session backup resumes in a few minutes."** This is normal after a restart or update while sessions recover. It clears within a few minutes. If it lasts over 10 minutes, health reports a "degraded" problem instead.
- **"Not set up for cloud backup."** This computer isn't part of a backup account. Turn on cloud backup or add this computer from another one.
- **"No cloud backup has completed yet."** Setup is done, but nothing has uploaded yet. The first upload creates the cloud copy of your account.
- **"Cloud backup 2 days behind"** or **"Cloud backup is stale (last backed up 5 days ago)."** Uploads have fallen behind. Look for another sentence on the same line that explains why.
- **"Capture halted while 3 backups await upload."** Backups are waiting for uploads to finish. Fix the upload problem, and backups resume.
- **"Capture halted after 3 consecutive capture failures."** Backups failed three times in a row. They try again once something changes, such as an update or a module's data.
- **"Cloud backup is waiting: the storage limit is full (121.2 of 128.8 GB used)."** The new backup would exceed your account's storage limit. Raise the limit or keep fewer backups. Health shows the amount used and the limit when the cloud reports both.
- **"Cloud backup paused: a backup wipe is finishing."** A wipe you started is still running in the cloud. Backups resume on their own.
- **"Cloud backup paused: a backup wipe didn't finish. Start the wipe again to complete it."** A wipe of your cloud backups started but stopped before it finished, and backups wait until it does. Start the same wipe again, and backups resume once it completes.
- **"Cloud backup retrying after an upload failed."** An upload failed and will be retried.
- **"Cloud backup failing: the cloud could not be reached."** Check your network connection and the `workerUrl` setting.
- **"Cloud backup paused: sign-in is required."** This computer couldn't get permission to upload.
- **"Cloud backup failing: the cloud refused the backup."** The cloud turned down the upload. Check the verbose health output for the reason.
- **"Cloud backup failing: local backup files are missing."** Files for a waiting backup are gone from the data folder.
- **"Cloud backup retrying: a fresh backup is needed."** or **"Cloud backup retrying: the upload reservation expired."** Backup and Restore will make a new backup or try the upload again.
- **"Cloud backup paused: the backup software needs an update."** Update CortexKit.
- **"Cloud backup failing: the latest attempt did not complete."** Check the verbose health output for the reason.
- **"Backup verification failed."** The daily check found missing or damaged data in the cloud.
- **"Daily backup check could not read the cloud."** or **"Backup verification was inconclusive."** The daily check couldn't finish. It runs again the next day.
- **"…'s backup list was rejected"**, starting with a module's ID. That module's backup list is invalid, so each new backup carries its earlier copy.
- **"Portable backup sources are missing."** Data that was backed up before is now missing, so its earlier copy is kept.
- **"Table exclusions were refused."** A module asked to leave some tables out, and they couldn't be left out safely. That module's earlier copy is kept, so its newer data is not backed up.
- **"Repo … wasn't backed up: …"** A project pushed the backup over its size limit. Narrow that project's `.engram` file.
- **"1 file over 2 GB was not backed up: …"** Files larger than 2 GiB are left out of folder and repo backups; the rest is backed up as usual.
- **"The backup catalog could not be written."** Backup and Restore couldn't write its own backup list in the data folder.
- **"Sessions are saved locally only."** Session history is saved on this computer, but it isn't uploading because there is no cloud backup account.
- **"Session backup is blocked."** Session history stopped uploading. Check the verbose health output.
- **"1 session waiting for the previous lease to expire."** After a restart, a session's uploads wait for the earlier hold on that session to expire. Other session sentences say a session is verifying its history, uploading, finishing recovery, or has a renewal or upload error.
- **"The backup journal is nearing its size limit."** The newest backup's record of its contents is getting large.
- **"Capture safety checks have not run yet."** Backup and Restore hasn't yet checked whether repeated failures should pause backups. This clears when the next backup is due.
- **"This computer's backup keys are out of date; enroll it again."** Another computer changed the account keys. Add this computer again from one that is up to date.
- **"The backup keys are unavailable from the vault."** The Credential Vault didn't answer. Backup and Restore keeps trying.
- **"The vault's backup keys do not match the keystore."** The keys in the vault and the setup file disagree.
- **"The vault has no backup keys. Recover this computer or add it again from another computer that already backs up."** This computer is set up for backup, but its backup keys are gone from the Credential Vault. See [Recover after losing every computer](#recover-after-losing-every-computer) if no other computer backs up.
- **"The backup keystore could not be read."** The setup file in the data folder can't be read. The verbose output gives the reason.
- **"Settings are invalid: …"** A setting is wrong. Backup and Restore keeps using the last valid settings. Fix the setting named in the sentence.
- **"The backup store could not be read for at least 10 minutes. Backup status may be out of date."** Check local store access before relying on the reported backup state.
- **"… restore runs need recovery before backups can run …"** A restore was interrupted, and backups wait until it is repaired. Look at the restore named in the sentence, then restart.
- **"Restore … needs inspection at live path …"** An interrupted restore left files that need a person to check. The sentence names the live, original and temporary paths.
- **"Cloud cleanup stopped: …; it needs an operator."** or **"The cloud's daily cleanup check is getting large; tell the engram maintainers."** Something in the cloud needs attention from the people who run the backup service.
