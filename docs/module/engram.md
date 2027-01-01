# Backup and Restore

Backup and Restore keeps an encrypted backup of your CortexKit data and helps you get it back. With cloud backup on, once a day it copies each module's data, your CortexKit settings folder and the project files you choose, encrypts everything on this computer and uploads it. Without cloud backup, it makes no daily backups. In both cases it also saves your Fonsos' session history, which lets a Fonso move to another computer or into an archive file.

## What it does

### Daily backups of module data

Each module tells Backup and Restore which of its data to back up. Backup and Restore reads that data while the modules keep running. By default, a new backup is due once the last capture is 24 hours old. What was made after it, such as a new chat, isn't in the backup until the next one. Set a preferred local time with [`backupHour`](#backuphour). The backup gives way when you use the computer. Data a module marks as rebuildable or device-only is left out. Backup and Restore's own database is rebuildable, so it is not backed up.

If a module's backup list is rejected, or its data can't be read, the new backup carries that module's earlier copy, and every other module is backed up as usual. Health names it, so you know that its newest data isn't in the backup. The databases of a module that is switched off are backed up as the module left them.

### Your CortexKit settings folder

Every backup includes your CortexKit settings folder. By default that is `~/.config/cortexkit` on macOS and Linux and `%APPDATA%\cortexkit` on Windows. If the folder doesn't exist, the rest of the backup still runs. Links inside the folder are skipped and reported. So are files that your user account can't read. A module can also keep files in its own subfolder out of the backup, for example because they only fit this computer. Those are reported too. If the module's backup list is rejected, the backup doesn't know which files these are. It then doesn't read the module's subfolder and keeps the earlier copy of it. If there is no earlier copy, the subfolder is left out and reported. If no backup has anything of a module's subfolder, health names the module.

### Project folders you opt in

Nightly backups include only bound project folders with a `.engram` file at the root. In a Git checkout, Git must track that file. An on-request project backup also backs up a bound plain folder without a list, in which case it takes the whole folder.

The `.engram` file is a UTF-8 list of what to include:

- Write one file or folder per line, relative to the root of the checkout.
- A trailing `/` means the line must name a folder. Without it, a file or a folder is fine.
- Folders are included with everything inside them.
- `#` starts a comment. Blank lines and spaces around a path are ignored.

These are refused: wildcards (`*`, `?`, `[`), lines starting with `!`, absolute paths, `..`, anything inside `.git`, and a line naming the root `.engram` file itself. One bad line rejects the whole list for that project, so a typo can't quietly back up less than you meant. Linked folders in a listed path also reject that project. Links inside an included folder are skipped and reported.

For example:

```
# Notes and designs for this project
notes/
design/mockups/
TODO.md
```

A listed path that doesn't exist is noted at backup time. A missing checkout is skipped, and its earlier backups are kept.

In a plain folder outside Git, Engram backs up the valid root `.engram` alongside the paths it selects, even if the list selects nothing. If the list changes between selecting the paths and capturing the file, the backup reports that the list was skipped. In a Git checkout the list comes back with the checkout, not from Engram.

### Restoring beside your live data

A restore never writes module data over the live copy. It puts the restored files into a folder that you choose, and the modules go on with the data they have.

**This version doesn't put a module's restored data back into use for you.** Some modules have a command for it. Stop the module, run its command on the restored file, and start the module again. For the chats of Third-Party Harnesses on macOS or Linux:

```sh
ck module stop thalamus-harness
~/.local/share/cortexkit/bin/ck-thalamus-harness restore-install <the restored store.db> --from-backup
ck module start thalamus-harness
```

The Credential Vault has a command of its own, `ck auth recover --from-backup`, but it can't finish yet. So its data can't be put back with one command in this version. See the [Credential Vault's page](https://docs.cortexkit.io/claustrum/).

Project files can go back to their original folder, if it is still bound in Fonsos and Projects, or to a folder you choose. A plain folder's `.engram` cannot be restored in place if that folder is now in a Git checkout. An in-place restore does not replace an existing file without your approval.

### Bringing project files from another computer

You can copy a project's backed-up files from another of your computers into its folder on this computer. Files you changed or deleted here are kept as they are. If the other computer has a different version, it is saved next to yours, with the other computer's name in the file name. The same happens to a file that a third computer brought here last, even if you didn't change it, because the version arriving now may be older.

A plain folder's backed-up `.engram` follows the same conflict and confirmation rules as other files. Preview and bring report that the list is skipped if the destination is inside a Git checkout.

The other version is also saved next to yours if the file is a database that is open here, or was open when its program ended. A file with the same name plus `-wal` or `-journal` then lies beside it and can hold your latest changes. If you want the other computer's version, close the program, move your database and that file to another folder, and rename the copy. If there is also a copy of a file that ends in `-wal` or `-journal`, rename both before you open the database, or its latest changes are missing: `x.db.from-Laptop` becomes `x.db`, and `x.db-wal.from-Laptop` becomes `x.db-wal`.

A file that is replaced keeps its permissions on this computer. A new file gets the permissions it was backed up with, and a new folder gets ordinary folder permissions.

### Fonso session history

Modules save their Fonsos' conversation logs through Backup and Restore. Each log is written on this computer first. With cloud backup on, new history uploads about every five minutes. While [backups are paused](#pause-backups), the network is metered or your account is out of credit, it is still saved on this computer and uploads later.

That history is what lets a Fonso move between your computers. Fonsos and Projects runs the move. It travels as encrypted data through CortexKit's shared storage, not through your backup account, so it works with or without cloud backup.

Fonso archive files use the same history. Archiving writes one encrypted `.ckagent` file on this computer and checks it before the Fonso stops writing there. You can restore an archive on this computer or another one.

### Without a cloud backup account

Without cloud backup, Backup and Restore makes no daily backups, not even on this computer. Session history is still saved here, Fonsos can still move between computers, and you can still write and restore archive files. On a computer without a cloud backup account, archive files are protected by a password you enter.

With cloud backup on, this computer keeps the older part of a long conversation only in the cloud. If cloud backup then ends here, because the backups were deleted or this computer left the account, that part is gone. The conversation goes on working, but a Fonso with such a conversation can't be moved or archived any more. Move or archive it before you end cloud backup.

## How to use it

### Turn on cloud backup

Sign in to CortexKit on the computer you want to back up. Open its Backup and Restore page, choose a storage limit, then select **Turn on backup**. You can do this from that computer or from a paired CortexKit app. The Credential Vault asks you to verify it's you. After confirmation, the first backup starts automatically. There is no cloud address to set.

If the page asks for a recovery key, create one in the Credential Vault first. That key protects the recovery copy; Backup and Restore does not issue separate recovery words. Keep your recovery words somewhere safe: you will need them if you lose every enrolled computer.

The storage limit is a ceiling, not a bill. You can raise it to 100 GB per account unless CortexKit has set a different maximum for your account. The page shows the current storage price when available; requests cost extra and depend on use. If backup is already on for your account, add the new computer by approval. If you no longer have the first computer, see [Recover after losing every computer](#recover-after-losing-every-computer).

### Add a second computer

1. Sign in to the same CortexKit account on both computers. In Connected Devices, pair the new computer with any one of your computers, and compare the pairing code when asked. That computer introduces the new one to your others, so you don't have to pair it with each of them.
2. Open Backup and Restore for the new computer and select **Use these backups**. If the other computer goes away in the middle, you don't have to do anything: it continues when that computer is back, also after a restart of either one.
3. Open the approval card on the other computer, on your phone, or in your paired CortexKit app. Check the name of the new computer. If you paired it with another of your computers, the card also shows that one's name under **Paired through**. Then select **Let it use my backups** and verify it's you. If nobody answers the card within a day, nothing is shared. You can cancel until the new computer has the keys.

After approval, the new computer starts its first backup automatically. It can read everything in your account's backups, including backups from your other computers. The original computer keeps backing up, and both computers count toward the same storage limit. There is no second code to compare or recovery key to enter. If you no longer have any computer that backs up, see [Recover after losing every computer](#recover-after-losing-every-computer).

If the new computer was off or could not connect, it keeps looking for the other computer's answer when it comes back. A finished answer is kept on the other computer for a week.

### Move existing backups to your vault's recovery key

If your backups still use a separate backup recovery code, update every enrolled computer and create a recovery key in the Credential Vault. Then request the move (`engram.recovery_move`) and approve it at this computer. The move replaces the recovery copy, not the backup keys. The old code stops working, but your other computers keep backing up without joining again.

Removing a computer normally rotates the backup keys. On an unmoved account that has a vault recovery key, approving the rotation also moves backup recovery to the vault. If that account has no vault recovery key yet, it can still remove a computer and receive a replacement legacy code. Explicitly removing a computer without rotating leaves the recovery copy unchanged and the removed computer may still hold the old backup keys. A computer whose own recovery key is outdated can't remove any computer, with or without new keys, until you [import the current one](#the-recovery-copy).

### A computer you lost

If a computer was lost, stolen or sold, remove it from your CortexKit account. **That doesn't take it out of your backup yet.** It still has the backup keys and still counts as one of your computers there. Whoever can use your user account on it can read the backups of all your computers, also those made later. It also goes on making backups, which count toward your storage limit.

No CortexKit program has a button yet that removes a computer from the backup. Until there is one, write to [help@cortexkit.io](mailto:help@cortexkit.io) from the email address of your account.

The backups of the lost computer stay in the cloud. You can restore them on any other computer that uses your backups. A new computer can too, once you have [added it](#add-a-second-computer).

### Recover after losing every computer

**This version can't do this yet.** Your backups stay in the cloud, and your vault's recovery key opens them, but the command that gets them back on a new computer is not finished. Keep your recovery key (the 24 recovery words or the password-protected key file). You will need it then, and nobody else can open your backups for you.

While one computer with your backups still runs, you don't need recovery: use its backups on the new computer, as described above.

**If you've lost the recovery key as well,** nobody can open these backups any more, and we can't either. They also keep a new backup from starting. Write to [help@cortexkit.io](mailto:help@cortexkit.io) from the email address of your account. We check that it's you and that none of your computers is left, and delete the old backups for good. Then you can turn on backup again and start with an empty one.

### Check backup status

Run `ck health engram --verbose`. Its summary is one line, such as "Backed up 3 hours ago.", followed by detail. The sentences you may see are listed under [Troubleshooting](#troubleshooting).

### Pause backups

Pause backups in the CortexKit desktop app, until a time you choose or until you resume them. Every upload that is running stops within a minute, also a backup you started yourself and the backup of a single project. What it has uploaded is kept. A backup that is still reading your data finishes reading and waits. When the pause ends, the upload goes on at once from where it stopped.

Conversations are saved on this computer as usual, but they don't upload during a pause. Moving a Fonso to another computer and copying a project's files between your computers go on. You can still start a backup yourself during a pause.

### If you run out of credit

**This isn't in force yet.** Today, no account is stopped for lack of credit, and no backup is deleted because of it. When it is in force: once your CortexKit account runs out of credit, nothing new uploads, neither backups nor conversations. Everything stays on this computer and waits. Reading your backups and restoring from them go on working. The backup page and `ck health engram` show the day on which your cloud backups will be deleted, 30 days after the credit ran out. After that day, nobody can bring them back. Add credit to your CortexKit account before then: uploads go on by themselves about a minute later.

### Restore

Choose a backup, or use the newest uploaded one, and choose what to restore. A trial run prepares the restore without changing anything and needs no confirmation. A real restore needs the person at the computer to confirm.

You can restore while a backup is uploading. The upload pauses, which can take up to a minute, and goes on by itself afterwards. While a backup is still reading your data, the restore answers that another run is active; try again when the upload has started.

Restoring or exporting an uploaded backup needs an internet connection, because this computer doesn't keep a full copy of the uploaded data.

A module's database can already be damaged when it is backed up. A restore gives it back as it was, together with everything else you chose, and names it. The module may then be unable to read some of its data; an older backup may hold a sound copy.

If some data isn't read during a backup, the backup keeps the last copy of it. When you look into such a backup or restore from it, the answer names the data that is older than the backup, with the time at which it was read. After you back up a single project, this is normal: that backup reads only the project and keeps the last copy of everything else. Backups made by earlier versions don't have this information.

Single files that couldn't be read can be older, too. So can the settings of a module whose backup list was rejected. Only the computer that made the backup names them, in its health and backup report.

A project can list a single database file. If an old log of that database (its name plus `-wal` or `-journal`) lies beside the place where the file would go, the restore stops and names the log, because the log could change the restored file. Close the program that uses the database. If the log is still there, move it to another folder. Then restore again. The log of a database can't be restored on its own either while the database is there. Restore both together.

When a restore replaces files, it keeps the originals for at least seven days unless you ask it not to. The seven days go by the clock of this computer. If it was wrong during the restore, the originals can be deleted sooner, at the earliest about a day after the clock is right.

### Fonso archive files

The Alfonso desktop app lists your Fonso archive files. It can also copy, import and delete them. Each file shows whether this computer can open it. A file you have restored before is marked, and you can still restore it again.

Deleting a Fonso archive requires a separate confirmation on this computer, even if you've already restored it. The prompt shows the archive ID and warns that it may be the only copy. If you decline or the computer can't verify your presence, the archive stays as it was. If another program has the file open and deletion fails, close that program before trying again. If the local database was replaced, the files in the `archives` folder appear in the list again soon after the next start.

Archive files are not part of the cloud backup. To keep one safe from losing this computer, save a copy somewhere else.

A file written with cloud backup on opens with the backup account's keys and asks for no password. After you purge the account, only computers that still have its keys can open such a file, and nobody can once they have left the account. If you turn on backup again on a computer that still has the keys, it keeps them for these files. Before you purge the account, and before a computer leaves it, you are told how many of these files are on that computer. Archives written after the purge ask for a password.

## Features

### On every system

Backups keep each file's contents and permissions. They do not keep owners, groups, access-control lists, extended attributes or alternate data streams. Backup and Restore doesn't report these losses file by file.

Actions that change or expose your backups ask the person at the computer to confirm first. The CortexKit service asks you to confirm at this computer: Touch ID or your password on macOS, Windows Hello on Windows, polkit on Linux. If none can ask, the action is refused. One action asks once: resuming a wipe or purge you already approved doesn't ask again.

### macOS

- File permission bits are restored. Special bits (set-user-ID, set-group-ID and sticky) are dropped on restore and listed in the restore report.
- Only you can read a new folder that a restore creates for a module's data. A new folder of a project gets ordinary folder permissions. A folder that was there before keeps its own.
- Backup and Restore treats a network as metered if macOS reports it as expensive (such as a phone hotspot) or uses Low Data Mode on it.

### Linux

- File permission bits are restored as on macOS.
- Backup and Restore asks NetworkManager whether the network is metered.

### Windows

- Windows keeps no executable bit. A file is backed up as read-only or writable, and restored the same way.
- Files that are reparse points, such as OneDrive placeholders, are skipped and not read. The backup report does not list them.
- Names Windows can't hold, such as reserved device names, names ending in a dot or space, or names with `<>:"|?*`, are skipped at backup and reported. A backup from another system that holds such a name can't be restored on Windows. Restore the other parts with a path filter. When you bring a project's files over from another computer, such files are left out and listed, and the rest arrives.
- Links are restored as placeholder files, not real links.
- Restores to network drives, shared folders or `subst` drives are refused.
- Restores under paths longer than about 248 characters fail.
- If another program holds a file open, the restore stops before changing that file. Close the program and run the restore again.
- Backup and Restore's private folders are readable only by you.
- Backup and Restore uses the Windows connection profile to check for metered or roaming connections.

## Security

### Encryption

Everything is encrypted on this computer before it uploads. Each piece of data gets its own key, made from a backup master key that only your computers hold. The cloud stores encrypted data and checks its structure. It holds no keys and has no way to decrypt your data.

### Where keys live

Your backup keys are stored in the Credential Vault. The rest of the setup, such as account and computer IDs, is in a file only you can read, in the data folder. That file is never included in a backup.

### The recovery copy

The cloud keeps an encrypted recovery copy of your backup keys. The Credential Vault derives the key that locks it; Backup and Restore never sees the recovery words or stores the derived key. Setup gives every computer a recovery key of its own, and only one of them opens your backups: the key of the computer where you turned backup on. Keep that one. To use the same key everywhere, import it on your other computers with `ck auth recovery-key import`.

If you replace your vault's recovery key, the computer that last matched the cloud copy checks for the change every hour while it is on. Keep it online with the vault unlocked so it can update the cloud copy.

On other computers, import the new recovery key when health says the keys differ. Until you do, those computers can't remove another computer from the backup. Changing the backup keys would lock them to the old recovery key again. Keeping them would let the removed computer continue reading your backups.

If you replace the recovery key while removing a computer is unfinished, start the same removal again. The confirmation tells you that the recovery key changed. The removal then finishes, and the recovery copy is locked to the new key. The same applies if backup recovery moved from the old recovery code to your vault's recovery key in the meantime.

### Actions that need the person at the computer

These actions ask the person at the computer to confirm before they start:

- turning on backup or moving an existing account to the vault's recovery key
- adding a computer, on the computer or phone that allows it
- giving this computer an entry of its own when another computer backs up as this one
- restoring, except a trial run, and bringing project files from another computer
- exporting a backup with its encrypted recovery copy
- deleting backups
- changing the storage limit, except when you raise it in the desktop app
- finishing the removal of a computer, if the desktop app offers that

Some other actions would ask as well, but no CortexKit program offers them yet: removing a computer from the backup, leaving the backup account on this computer, purging the account with all its cloud backups, wiping the cloud backups for a fresh start, changing how long backups are kept, releasing old backups, and recovery after losing every computer.

Checking status, running a backup, checking a backup and normal session saving need no confirmation.

If another computer removed this one, sign in with the backup account again before leaving locally. Backup and Restore verifies the removal before it asks you to confirm local erasure. This does not purge the backup account. Conversations go on working here, but the older part of long ones was only in the cloud. If this computer is still enrolled, signing in alone does not permit the erasure. If the backup account no longer exists, no sign-in is needed, and the question says how many archive files can't be opened afterwards.

An export prefers the account's current encrypted recovery copy even for an older backup. If the cloud's recovery copy can't be read and a usable local one exists, it can use that copy instead. The backup's data still comes from the cloud. Check the recovery copy listed in the export result rather than assuming it matches the date or keys of the backup you selected.

### What it stores on this computer

Backup and Restore keeps its data in one folder by default:

- macOS and Linux: `~/.local/share/cortexkit/engram`, or `$XDG_DATA_HOME/cortexkit/engram` if you set it
- Windows: `%LOCALAPPDATA%\cortexkit\engram`

The folder holds the local database (`store.db`), the setup file (`keystore.json`), a note about the newest uploaded backup (`newest-backup.json`), the `archives` folder for Fonso archive files and the `logs` folder. The setup file must stay readable only by you. If it isn't, Backup and Restore refuses to load it.

### Repair a damaged database

If Backup and Restore reports database damage, run `ck doctor --fix` and choose the database repair. Read the plan before you confirm. Backup and Restore must be stopped during the repair. Close any other program that has its database open, too.

The repair builds a new database from what can still be read. The result tells you if any chats need to come back from the cloud, be sent again, or are missing an earlier part. Start Backup and Restore again afterwards. The damaged copy stays on this computer for 30 days, and `ck doctor` tells you when it was kept and how much space it uses. You can choose to delete it sooner. It isn't included in any backup.

If there isn't enough free space, free the amount the doctor asks for and try again. If it says the database is from a newer version, update CortexKit first. If the doctor says it can't safely complete the repair, leave the files in place and write to help@cortexkit.io.

Damage can stop new backups without damaging the copies already in the cloud. If Backup and Restore can't open the database, it stays available to report the problem. A busy database isn't damage: the program retries quickly at first and then every 30 seconds. It also retries temporary problems such as a full disk or missing permission.

### The log

Backup and Restore writes down what it does and what goes wrong: when it starts, each backup and its result, uploads, restores, moves, deletions and changed settings. There is one file for each day, in the `logs` folder inside the data folder:

- macOS and Linux: `~/.local/share/cortexkit/engram/logs`, or `$XDG_DATA_HOME/cortexkit/engram/logs` if you set it
- Windows: `%LOCALAPPDATA%\cortexkit\engram\logs`

A file is deleted once it is two weeks old. The log stays on this computer: it is not backed up, and only you can read it. It can name your files, folders and projects. It never contains keys, recovery words, passwords or sign-in tokens.

To read it, see [Read the log](#read-the-log).

### Retention

The cloud keeps the last 7 days of backups for each computer. A backup stays while it is among that computer's 7 newest, or while it is younger than 7 days. The newest backup of each computer always stays, until you delete it yourself after the computer was removed from the backup.

A backup that falls outside this rule is set aside for two days and then retired. A restore can start during those two days, and a backup is not retired while a restore is using it. The daily cleanup deletes its data later, once it has seen the data unused twice and at least 48 hours and 8 minutes have passed since the first sighting.

A backup also keeps the last copy of anything that later stopped being backed up, such as data from a removed computer. Releasing old backups drops that hold. The data is deleted after normal retention and a grace period. Other backups that still use the same data keep it.

**What you delete on your computer stays in the backups from before.** That includes chats and memories that you deleted for good. Those backups go away by themselves, about two weeks later if your computer backs up every day. If it stops backing up, its last 7 backups stay, and what you deleted stays in them. If you can't wait, let it make a new backup first and then delete the older ones, as described below.

### Delete backups

You can delete single backups in the CortexKit desktop app. The person at the computer has to confirm it, because a deleted backup can't be brought back.

A computer that uses your backup account always keeps its newest backup, and any backup that holds the last copy of something. A computer that was removed from the backup makes no new backups, so you can delete all of its backups, the last one too. A backup of it that holds the last copy of something can only be deleted together with all others that are left of that computer. The question then says that nothing of that computer stays in the cloud. Until then its name stays with its backups. Its conversations belong to your account and stay.

A backup that a restore is using can't be deleted until the restore is done. The cloud frees the space a few days later.

### Known limits

- Owners, access-control lists, extended attributes and alternate data streams are not backed up.
- If backups can't upload, at most three wait on this computer. After that, new backups pause until those upload.
- After three failed backups in a row, Backup and Restore tries once a day at the usual time. It tries again at once when something changes, such as an update, a setting or a module's data.
- A full backup is only started when the disk has room for it and at least 1 GB more. Until then, Backup and Restore looks again every five minutes.
- One backup can hold up to 131,072 pieces of data. Raising your storage limit doesn't change this. If everything doesn't fit, the backup leaves out the largest project folders and files. The backup page and health summary name what was left out. If module data alone doesn't fit, the backup fails.
  - **Earlier backups keep the folder.** The cloud keeps the newest backup that has it, also when other backups of that age are deleted, until you release that copy yourself. You can restore the folder from there, as it was then. Newer changes in it are only on this computer.
  - **To make room, back up less of a project.** Each line in its [`.engram` file](#project-folders-you-opt-in) names a folder or file to back up. Remove the lines you can do without. To leave out only a part of a folder, replace its line with lines for the subfolders and files you want to keep. For example, replace `docs/` with `docs/plans/` and `docs/notes.md`. In a plain folder, a new `.engram` file has the same effect.
- Archive files are not part of the cloud backup.

## Settings

You can change these settings in the CortexKit desktop app's Settings screen, or in the settings file. The file is `cortexkit/engram.jsonc` in your config folder:

- macOS and Linux: `~/.config/cortexkit/engram.jsonc`, or under `$XDG_CONFIG_HOME` if you set it
- Windows: `%APPDATA%\cortexkit\engram.jsonc`

Every setting applies live, with no restart. If a change is invalid, Backup and Restore keeps using the last valid settings and reports the problem in its health summary.

Backup and Restore never rewrites this file or makes a backup copy of it. If the file names a setting it doesn't know, Backup and Restore refuses the file and names the unknown key.

### `/meteredUploadOptin`

Whether scheduled backups and conversations may upload on a metered network, such as a phone hotspot. When it's off, backups are made and conversations are saved on this computer, and both wait to upload until you're on an unmetered network. A scheduled upload that is running stops within about a minute when this computer changes to a metered network, and later goes on from where it stopped. After three waiting backups, no new ones are made until those have uploaded. What you ask for yourself, such as **Back up now**, uploads anyway. This setting applies on macOS, Linux and Windows. If the system doesn't report the network cost, Backup and Restore treats it as unmetered.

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

## Commands

Backup and Restore has no `ck` commands of its own.

## Troubleshooting

`ck doctor` checks that its program is installed and that it runs healthy. For detail, run `ck health engram --verbose`.

### Read the log

Run `ck module logs engram` to see what Backup and Restore did and why something failed. You can also open the files in the [`logs` folder](#the-log) with any text editor. Their names contain the day, in UTC.

If you report a problem with `ck doctor --issue`, the report is public, so it takes only part of the log. It keeps our own fixed sentences and harmless values such as error codes, sizes and durations. Error texts and the names of files, folders, projects and computers stay out. Paths, sessions and other IDs are replaced by random stand-ins. You see the whole report before it is sent.

### What the health summary means

The health summary is one line. It may show these sentences:

- **"Backed up 3 hours ago."** Everything is working.
- **"Starting up: session backup resumes in a few minutes."** This is normal after a restart or update while sessions recover. It clears within a few minutes. If it lasts over 10 minutes, health reports a "degraded" problem instead.
- **"Not set up for cloud backup."** This computer isn't part of a backup account. Turn on cloud backup or add this computer from another one.
- **"No cloud backup has completed yet."** Setup is done, but nothing has uploaded yet. The first upload creates the cloud copy of your account.
- **"Cloud backup 2 days behind"** or **"Cloud backup is stale (last backed up 5 days ago)."** Uploads have fallen behind. Look for another sentence on the same line that explains why.
- **"Capture halted while 3 backups await upload."** Backups are waiting for uploads to finish. Fix the upload problem, and backups resume.
- **"Backups and conversations wait to upload because this network is metered. Connect to another network, or turn on Upload on metered networks."** Your system reports this network as metered, such as a phone hotspot, and [`/meteredUploadOptin`](#metereduploadoptin) is off. After three waiting backups, no new ones are made until they upload.
- **"Capture halted after 3 consecutive capture failures."** Backups failed three times in a row. Backup and Restore now tries once a day, and at once when something changes, such as an update or a module's data. Look in the [log](#read-the-log) for the reason.
- **"Not enough free disk space for the next backup: …"** The sentence says how much space the backup needs and how much is free. Make room on the disk, and the backup starts within five minutes.
- **"Cloud backup is waiting: the storage limit is full (121.2 of 128.8 GB used)."** The new backup would exceed your account's storage limit. Raise the limit or delete older backups. Health shows the amount used and the limit when the cloud reports both.
- **"Cloud backup paused: a backup wipe is finishing."** A wipe you started is still running in the cloud. Backups resume on their own.
- **"Computer "Studio" (ab12cd34) never finished joining your backup but is still on its list, so remove it there."** You let that computer in, but it never got the answer, and Engram couldn't take it off the list again. It gets no backup keys. Remove it in the list of your computers. Start its setup again if you still want it in the backup.
- **"Cloud backup paused: a backup wipe didn't finish. Start the wipe again to complete it."** A wipe of your cloud backups started but stopped before it finished, and backups wait until it does. Start the same wipe again, and backups resume once it completes. If the cloud may not have received it yet, you are asked again first, because the wipe then also takes what your other computers have backed up meanwhile.
- **"Cloud backup retrying after an upload failed."** An upload failed and will be retried.
- **"Cloud backup failing: the cloud could not be reached."** Check your network connection.
- **"Backup and Restore can't verify the server's certificate. A company network or an antivirus program may be inspecting the connection."** This can also appear when restoring from the cloud (`cloud_certificate_unverified`). On a company network, Backup and Restore uses the proxy and the certificates that are set on this computer. It still refuses certificates for the wrong server name. Ask your network administrator to check the certificate settings if this persists.
- **"Backup and Restore can't reach the proxy that's set on this computer."**, **"The proxy that's set on this computer doesn't let Backup and Restore reach the backup service."** or **"The proxy that's set on this computer wants a sign-in that Backup and Restore doesn't have."** The first one is normal away from the company network whose proxy is set, and backups go on when you're back. If one of them persists, ask your network administrator. Restores and turning on backup can fail for the same reasons.
- **"This computer's clock is wrong, so Backup and Restore can't use the cloud. Turn on automatic date and time."** The clock is a few minutes or more ahead of the real time or behind it, so the cloud refuses to sign this computer in (`clock_wrong`). Turn on automatic date and time in the system settings. Backups then go on by themselves. Lists, restores and turning on backup can fail for the same reason. If Windows and Linux share this computer, each of them may set the clock differently when it starts. If the clock is off by months, you see the next sentence instead.
- **"This computer's clock may be wrong. By its date, the certificate of the backup service isn't valid. Turn on automatic date and time."** Every certificate is valid only between two dates, and a clock that is off by months lies outside of them (`cloud_certificate_date`). This happens for example when the battery on the mainboard is empty. Turn on automatic date and time in the system settings. Backups then go on by themselves. If the clock is right, a company network or an antivirus program may be using an expired certificate. Ask your network administrator then.
- **"The backup account of this computer was deleted, and its cloud backups with it. Turn on backup to start again."** The CortexKit account whose backups this computer made no longer exists, or its backups were purged. Lists and restores say the same. Sign in to the account you want to use now and turn on backup, or press **Use these backups** if another of your computers has already started again. Conversations go on working here meanwhile, and Fonso archive files from before still open on this computer.
- **"This computer was removed from your backups."** Another computer took this one off your backup account, so it no longer uploads. It can't list, restore or export backups either. To get it back in, press **Use these backups** on its backup page and allow it on one of your other computers or your phone. Your files stay, and so do its uploaded backups. A backup that was still waiting for its upload is deleted, and a new one is made. The list of computers then has a second row for this one: the old entry, with its uploaded backups.
- **"Another computer is backing up as this one. This happens after moving to a new computer or restoring a copy of the disk."** Two computers hold the same setup, for example after a migration, and the other one made the newest backup. This computer stops backing up, so that neither overwrites the other's backups. If you keep using both, press **Use these backups** on this computer's backup page and confirm that it's you. It then gets an entry of its own and starts a new series of backups. The other computer and all uploaded backups stay as they are. If a backup on this computer hasn't been uploaded yet, the question says that it is deleted. The next backup saves your files as they are then. Until then, use only one of the two. If there is no second computer, because you put this one back from a copy, or undid an update after you had wiped your backups, the same button helps.
- **"Cloud backup failing: the cloud refused the backup."** The cloud turned down the upload. Check the verbose health output for the reason.
- **"Cloud backup failing: local backup files are missing."** Files for a waiting backup are gone from the data folder.
- **"Cloud backup retrying: a fresh backup is needed."** or **"Cloud backup retrying: the upload reservation expired."** Backup and Restore will make a new backup or try the upload again.
- **"Cloud backup paused: the backup software needs an update."** Update CortexKit.
- **"Keep this computer on and online longer, until the backup finishes."** Two uploads in a row ran out of time. Backup and Restore says how far the last upload got, for example: **"The last upload sent 7 of 19 pieces before it had to start over."** If it cannot tell, it says **"How far the last upload got is unknown."** Leave this computer on and connected until the next upload finishes.
- **"Cloud backup failing: the latest attempt did not complete."** Check the verbose health output for the reason.
- **"Backup verification failed."** The daily check found missing or damaged data in the cloud. The next backup uploads that data again, as long as it is still on this computer. Older backups keep the damage.
- **"Daily backup check could not read the cloud."** or **"Backup verification was inconclusive."** The daily check couldn't finish. It runs again the next day.
- **"The backup list of … was rejected."** The sentence names the module. That module's backup list is invalid, so each new backup carries its earlier copy.
- **"Portable backup sources are missing."** Data that was backed up before is now missing, so its earlier copy is kept.
- **"Left out of the backup: the data of … couldn't be read; its last copy is kept."** The sentence names the module. Its data is damaged or not readable by your user account, or the module started while its database was being read; the next backup then has it. Everything else was backed up. Look in the [log](#read-the-log) for the reason. If the sentence ends with "has never been backed up yet", there is no copy of this data in any backup.
- **"The settings folder of … isn't in any backup: …"** A module's subfolder of your settings folder would be missing if you lost this computer. Either the module keeps all of it on this computer, or its backup list was rejected and no earlier backup has a copy. In the second case, update CortexKit. See [Your CortexKit settings folder](#your-cortexkit-settings-folder). Everything else is backed up.
- **"Files in … could not be read: …"** These files in a project, in your settings folder or in a folder that you or your Fonsos fill were left out, because your user account can't read them. The rest of the folder was backed up, with the earlier copies of these files if there are any.
- **"Files in … did not fit into the backup: …"** One backup can hold a limited amount of data, and a folder that you or your Fonsos fill gets what everything else leaves. The largest files were left out. Move them somewhere else if you want the rest of the folder to have room, and back them up another way.
- **"Files in … were left out, because a computer that ignores upper and lower case can't tell their names from others in the folder: …"** The files named here have the same name as another one, apart from upper and lower case, or are in such a folder. Rename them.
- **"Files in … were left out because this computer's disk has no room for them: …"** A backup is first collected on this computer's disk, and then uploaded. Free some disk space; the next backup then takes these files.
- **"This computer's disk has no room for a folder in …"** Nothing new of a folder that you or your Fonsos fill was backed up. The rest of the sentence says whether its last copy is kept. Free some disk space.
- **"The backup has no room for a folder in …"** Not even the small files of a folder that you or your Fonsos fill fit into the backup, so nothing new of it is backed up. The rest of the sentence says whether its last copy is kept. Remove files from that folder.
- **"Table exclusions were refused."** A module asked to leave some tables out, and they couldn't be left out safely. That module's earlier copy is kept, so its newer data is not backed up.
- **"The folder … in … wasn't in the last backup, because there is more data here than one backup can hold."** The same sentence can name a single file or a whole project. Your storage limit is not the reason. Earlier backups still have the folder if it ever fitted, and the backup page says when it was last saved. Leave something out of the project's `.engram` file to make room; [Known limits](#known-limits) says how. If the sentence goes on with "Everything else was saved", nothing else is missing.
- **"The project … wasn't backed up: …"** The reason follows the colon. If `.engram` isn't added to Git, add it, or delete it to stop backing up the project. If Git isn't installed, install it; on a Mac, run `xcode-select --install`. With more than two projects, health shows how many there are and the first one.
- **"Projects weren't backed up: Fonsos and Projects didn't answer, and their last copies are kept."** Without that module's list, Backup and Restore doesn't know which projects to back up. The new backup keeps the projects as they were in the last one. Turn on or restart Fonsos and Projects.
- **"1 file over 2 GB was not backed up: …"** Files larger than 2 GiB are left out; the rest of the folder or project is backed up as usual.
- **"The backup catalog could not be written."** Backup and Restore couldn't write its own backup list in the data folder.
- **"Sessions are saved locally only."** Session history is saved on this computer, but it isn't uploading because there is no cloud backup account.
- **"Session backup is blocked."** Session history stopped uploading. Check the verbose health output.
- **"1 session waiting for the previous lease to expire."** After a restart, a session's uploads wait for the earlier hold on that session to expire. That takes about five minutes. If it lasts much longer, another computer may be running with a copy of this one's data. Other session sentences say a session is verifying its history, uploading, finishing recovery, or has a renewal or upload error.
- **"New messages in 1 conversation aren't saved for moves and backup."** The signed history of this conversation in the cloud didn't pass its check, so Backup and Restore stopped adding to it. The conversation itself goes on, and nothing that was saved is lost. The check runs again after a restart, and after a computer joined or left the account. If the message stays, report it with `ck doctor --issue`.
- **"New messages in 1 conversation aren't saved until the backup service is updated."** This computer has more of the conversation than the cloud, and the backup service is too old to replace its copy. Nothing is lost, and saving goes on by itself after the update.
- **"The backup journal is nearing its size limit."** The newest backup's record of its contents is getting large.
- **"Capture safety checks have not run yet."** Backup and Restore hasn't yet checked whether repeated failures should pause backups. This clears when the next backup is due.
- **"This computer needs the new backup keys. …"** The backup keys changed because one of your computers was removed. This computer gets the new ones from any of your other computers by itself, as long as the two are paired in Connected Devices, and then its backups go on. The rest of the sentence says if you can help: turn on the computer it names, update CortexKit there, or pair this computer with one that already backs up. If it says that two computers disagree about your backups, report it with `ck doctor --issue`.
- **"Your backups open with the recovery key of another computer, not with this one's, so keep that key or import it here."** This is normal on a second computer and stops nothing. See [The recovery copy](#the-recovery-copy).
- **"The backup keys are unavailable from the vault."** The Credential Vault didn't answer. Backup and Restore keeps trying.
- **"The vault's backup keys do not match the keystore."** The keys in the vault and the setup file disagree.
- **"This computer lost its backup keys."** This computer is set up for backup, but its backup keys are gone from the Credential Vault, for example because the system's keychain was reset. Press **Use these backups** on its backup page and allow it on one of your other computers or your phone. If the sentence goes on with **"You need your recovery key."**, no other computer backs up. See [Recover after losing every computer](#recover-after-losing-every-computer).
- **"The backup keystore could not be read."** The setup file in the data folder can't be read. The verbose output gives the reason.
- **"Files left over from an interrupted archive couldn't be cleaned up, so archives can't be saved, restored or deleted yet."** Backup and Restore keeps trying, and everything else goes on. If the sentence stays, another program may hold the file, or it belongs to another user. The log names the file.
- **"Settings are invalid: …"** A setting is wrong. Backup and Restore keeps using the last valid settings. Fix the setting named in the sentence.
- **"The backup store could not be read for at least 10 minutes. Backup status may be out of date."** Check local store access before relying on the reported backup state.
- **"… restore runs need recovery before backups can run …"** A restore was interrupted, and backups wait until it is repaired. Look at the restore named in the sentence, then restart.
- **"Restore … needs inspection at live path …"** An interrupted restore left files that need a person to check. The sentence names the live, original and temporary paths.
- **"Cloud cleanup stopped: …; it needs an operator."** or **"The cloud's daily cleanup check is getting large; tell the engram maintainers."** Something in the cloud needs attention from the people who run the backup service.
