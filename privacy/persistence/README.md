# Encrypted persistence (LUKS2)

## What it does
Creates an **encrypted** partition on the USB stick to keep `/home`,
configuration and tool data between boots. It is **optional**: without it,
every session is temporary (live mode).

- **Non-destructive**: it creates a new partition in the stick's free space;
  the live partition is not modified.
- **Never on the internal disk**: the scripts only operate on the USB device
  you specify.
- **Encryption**: LUKS2 with a passphrase. Without the passphrase the data
  cannot be read.

## Create the persistence partition
```bash
sudo ./make-persistence.sh /dev/sdX          # new partition in the free space
# or use an existing partition:
sudo ./make-persistence.sh --partition /dev/sdX3
```
The script shows the device and asks you to type `CONFERMO` (Italian for
"I confirm") to proceed.

## Unlock / verify
At boot, choose the **persistence** entry and enter the passphrase. To verify
manually from a terminal:
```bash
sudo cryptsetup open /dev/sdX3 cyberdistro_persistence
sudo mount /dev/mapper/cyberdistro_persistence /mnt
ls /mnt
```

## Backing up the passphrase and the LUKS header
- **Passphrase**: write it down in a password manager or on paper in a safe
  place. If you lose it, the data **cannot** be recovered (that's the whole
  point of encryption).
- **LUKS header** (recommended): a damaged header makes the data unreadable
  even with the right passphrase. Back up the header:
  ```bash
  sudo cryptsetup luksHeaderBackup /dev/sdX3 --header-backup-file luks-header.img
  ```
  Keep `luks-header.img` offline and safe. To restore it:
  ```bash
  sudo cryptsetup luksHeaderRestore /dev/sdX3 --header-backup-file luks-header.img
  ```

## Stated limits
- Persistence protects data **at rest** on the stick. It does not protect it
  while the volume is unlocked and mounted.
- Secure/forensic erasure of data from flash memory **cannot be guaranteed**
  because of the wear-leveling performed by NAND controllers. We don't promise
  a forensic wipe.
- RAM, firmware and external devices can retain traces outside our control.
