# Compatibility matrix

Transparency rule: always distinguish between **verified** · **theoretically
supported, not tested** · **VM only** · **not supported** · **requires
configuration**. In the alpha, **nothing has been verified on physical
hardware yet**; the table lists the project's expectations, not promises.

## Architecture
| Target | Status | Notes |
|---|---|---|
| x86-64 (Intel/AMD) | theoretically supported, not tested | Primary target |
| Intel Mac (x86-64) | theoretical | Boot via ⌥ (Option); T2 models require configuring Startup Security |
| Apple Silicon (ARM64) | not supported (native USB boot) | VM only / Asahi-style assisted install; separate image, out of scope for the alpha |

## Firmware / boot
| Feature | Expected status | Notes |
|---|---|---|
| UEFI | supported (to be tested) | GRUB EFI |
| Legacy BIOS | supported (to be tested) | isohybrid, GRUB PC |
| Secure Boot | **not supported in the alpha** | Unsigned; disable it, or see the shim+MOK roadmap |
| USB 3.x | recommended | Adequate performance |
| USB 2.0 | supported, slow | Documented |

## Hardware requirements
| Profile | CPU | RAM | Notes |
|---|---|---|---|
| Basic | x86-64 dual-core | 4 GB | Essential tools, lightweight desktop |
| Standard | x86-64 quad-core | 8 GB | Full experience |
| Professional | modern x86-64 | 16 GB+ | Forensics/RE, VMs, heavy memory use |

## Peripherals
| Component | Status | Notes |
|---|---|---|
| Built-in Wi-Fi | depends on the chip | Firmware included (iwlwifi/realtek/atheros); **monitor mode** detected at runtime, not guaranteed |
| External Wi-Fi adapter | recommended for wireless work | Needed if the built-in chip doesn't support monitor mode |
| Ethernet | generally supported | |
| GPU | basic modesetting | Full acceleration not guaranteed on every GPU |
| HiDPI displays | supported (Plasma scaling) | To be tested per model |
| Suspend/resume | to be tested | Behavior not guaranteed on every firmware |

The matrix must be updated with **real** results as specific models are
tested (manufacturer, model, firmware, UEFI/BIOS boot result, Wi-Fi, notes).
