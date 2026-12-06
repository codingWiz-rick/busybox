# BusyBox for Android Systems Engineering

A specialized BusyBox distribution providing native, zero-dependency tooling for Android low-level systems engineering, boot partition patching, runtime property manipulation, binary analysis, and early-boot kernel module loading.

All applets compile into a standalone static musl binary for AArch64 target devices (`bin/busybox-arm64`), with optional build targets for x86_64 host workstations (`bin/busybox-x86_64`) and dynamic AArch64 GNU glibc containers (`bin/busybox-arm64-glibc`), replacing external standalone dependencies (`magiskboot`, `resetprop`, `patchelf`, `readelf`, `adb`, and ad-hoc shell scripts).

---

## Applet Index

| Category | Applets | Description |
| :--- | :--- | :--- |
| **1. Boot, Ramdisk & Filesystems** | `init_wrapper`, `aimg`, `dtc`, `simg2img`, `img2simg`, `mksquashfs`, `sqfstar`, `unsquashfs`, `sqfscat`, `tune2fs`, `resize2fs`, `fsck.f2fs` | PID 1 init wrapper, boot/super image patcher, Device Tree compiler, sparse conversion, SquashFS suite, and ext4/F2FS inspection & repair |
| **2. ELF & Binary Tooling** | `fexec`, `readelf`, `patchelf`, `ksyms`, `nm`, `objdump`, `objcopy`, `size`, `ranlib`, `ar`, `addr2line`, `c++filt`, `strip`, `file` | In-memory binary execution, ELF dynamic patching, object/archive binutils, DWARF line resolution, and C++ demangling |
| **3. Platform & SELinux** | `resetprop`, `getprop`, `setprop`, `run-as`, `sepolicy`, `getenforce`, `setenforce`, `selinuxenabled`, `selinuxmon`, `procmon`, `sendevent`, `log`, `klog` | Shared-memory property engine, app UID switching, SELinux injector, AVC/process monitors, input injection, and kernel ring buffer monitor |
| **4. Android Binder IPC** | `servicelist`, `binder_ping`, `binder_dump`, `binder_call` | Pure C `/dev/binder` service discovery, latency benchmarking, and typed RPC transactions |
| **5. Networking & Debugging** | `adb`, `tailscale`, `ipmon`, `firewallmon`, `portsmon` | Standalone ADB client, Tailscale LocalAPI CLI, netlink IP/route monitor, idempotent iptables/ip6tables enforcer, and port-bind monitor |
| **6. Hardware Bus & GPIO** | `i2c-tools` (`i2cdetect`, `i2cdump`, `i2cget`, `i2cset`, `i2ctransfer`), `gpio-tools` (`gpiodetect`, `gpioinfo`, `gpioget`, `gpioset`, `gpiomon`) | Linux I2C bus tools and character device GPIO controller suite |
| **7. Display Switcher** | `displayswitch` (`fbswitch`, `fbtools`) | DRM/KMS and FBDEV graphics compositor lifecycle and display buffer manager |
| **8. Mobile SoC Silicon Engine** | `socprobe` (`socreg`, `regprobe`, `pllprobe`) | In-memory Qualcomm SDM439/MSM8937 silicon database and live EL0 assembly register audit |
| **9. Process Tracing & Userspace Virtualization** | `strace`, `fakeroot`, `faked`, `faketime`, `proot` | Multi-arch syscall tracer, static/preload fake root & IPC daemon, vDSO-safe time virtualization, and userspace chroot/bind-mount container runner |
| **10. Containers & Event Monitors** | `nspawn`, `nsenter`, `fanotifyd` (`fanotify`), `fswatch`, `netlink` (`procevents`) | Linux namespace container runner & file-transfer enter, fanotify/inotify daemons, and generic kernel netlink/cn_proc listener |

---

### 1. Boot, Ramdisk & Kernel Module Engines

#### `init_wrapper` (aliases: `init`, `early_init`, `init_wrap`)
Dual-stage Android init wrapper executing as PID 1 (`/init`) in Android ramdisks to coordinate early module loading and intercept second-stage init prior to SELinux policy enforcement.

* **First-Stage PID 1 (`/init`)**:
  * Creates `/dev` and mounts early pseudo-filesystems (`/proc`, `/sys`).
  * **Emergency Safe Mode**: Probes `/dev/input/event*` for hardware emergency keys (`KEY_VOLUMEDOWN` 114, `KEY_VOLUMEUP` 115, or `KEY_POWER` 116). If any key is held during early boot, custom module loading is aborted to prevent bootloops. Hardware key polling can be filtered via cmdline (`init_wrapper.key=volup|voldown|power|any`) or bypassed (`init_wrapper.ignore_keys=1`) for devices with stuck buttons.
  * **Additional Cmdline Overrides (`/proc/cmdline`)**: `early_init.modules=<m1,m2...>` (extra module list), `<module>.<param>=<val>` (passed to `finit_module`), `early_init.target=<path>` (override `/init.real` chainload target), and software bypass switches (`init_wrapper.disable=1`, `early_init.disable=1`, `kcompat.disable=1`, `safe_mode=1`).
  * **In-Memory Module Loader**: Discovers modules listed in `modules.load` or the rootfs. Decompresses raw `.ko` and compressed `.ko.gz` / `.ko.xz` archives into anonymous memory and loads them via `sys_finit_module` (or `sys_init_module`) entirely in RAM without temporary files.
  * **Second-Stage Interception**: Mounts temporary `tmpfs` on `/data`, copies BusyBox to `/data/init_wrap`, remounts rootfs read-write (`MS_REMOUNT`), and patches NUL-terminated `"/system/bin/init"` strings inside `/init.real` to `"/data/init_wrap"` prior to chainloading.
  * **Init Handoff**: Detaches early mounts via `umount2(..., MNT_DETACH)` and chainloads `/init.real`.

* **Second-Stage Interception (`selinux_setup` / `second_stage`)**:
  * Executes before Android init compiles and enforces SELinux policy.
  * **System Payload Staging**: Locates `kroot.apk` (scanning `/kroot.apk`, `/app/kroot.apk`, `/system/kroot.apk`, `/data/kroot.apk`, `/tmp/kroot.apk`, `/sdcard/kroot.apk`) and stages `kroot.apk` (`0644 system:system u:object_r:apk_data_file:s0`) and `busybox` (`0755 root:root u:object_r:system_file:s0`) into `/data/system/kroot/` before userland handoff.
  * **PMS Cache Purge**: Clears `/data/system/package_cache/*` and conflicting external userland installs/dalvik caches to force PackageManagerService re-indexing.
  * **In-Kernel VFS Redirection**: Registers transparent VFS remap rules via `/proc/kroot/vfs_remap` when the optional `kcompat`/`kroot` kernel module is active; skips cleanly if `/proc/kroot/vfs_remap` is absent.
  * Detaches temporary staging mounts and chainloads `/system/bin/init selinux_setup`.

* **CLI Staging Mode (`--stage`)**: Stages manager APK and BusyBox into `/data/system/kroot` from recovery installer scripts (requires `/data` to be mounted and decrypted).

```bash
# Stage manager APK and BusyBox into /data/system/kroot from recovery installer scripts
busybox init_wrapper --stage /path/to/kroot.apk /path/to/busybox
```

---

#### `aimg`
Universal Android boot, recovery, and vendor image inspection, unpack, repack, and patching suite across Header v0 through v4.

* **Header Support**: Full parsing and rebuilding for Header v0/v1/v2 (legacy split images), Header v3 (Android 11/12+ System-as-Root [SAR]), and Header v4 (Android 13+ with bootconfig).
* **Staging Unpack/Repack Flag Engine**: Modifies boot headers, kernel command lines, ramdisk properties, and bootconfig automatically via an isolated temporary directory (`/tmp/mb_flags_XXXXXX`) and repacks the target image (`--patch-cmdline` edits boot headers directly).
* **Build Flag & Debug Manipulation**:
  * `aimg --build-status [boot.img|--live]`: Audits whether the image/system is `user`, `userdebug`, or `eng` (auto-detects the active boot partition if no target argument is passed).
  * `aimg --set-build-type <boot.img|--live> <user|userdebug|eng>`: Updates `ro.build.type` and build personality across cmdline, ramdisk properties, and bootconfig.
  * `aimg --set-debuggable <boot.img|--live> <1|0>`: Sets `ro.debuggable`, `androidboot.debuggable`, `ro.build.type`, `security.perf_harden`, and `printk.devkmsg=on`.
  * `aimg --set-insecure-adb <boot.img|--live> <1|0>`: Disables USB adb authorization and authentication checks (`ro.secure=0`, `ro.adb.secure=0`).
* **Direct Kernel Splicing & Payload Extraction**:
  * `aimg --flash-kernel <kernel_img> [partition_or_auto] [--backup] [--no-verify] [--dtb <dtb>]`: Unpacks the target boot partition, splices raw/compressed `<kernel_img>` into place while preserving existing ramdisk, cmdline, and AVB footer alignment, and flashes the spliced boot image. Writing live boot partitions on AVB 2.0-enforcing devices requires an unlocked bootloader and verification disabled in `vbmeta`.
  * `aimg -e <payload.bin> <partition> <out.img>`: Extracts partition images directly from OTA `payload.bin` archives.
* **Extended Patching, Super & Signing**: Flashable AnyKernel3 / Magisk-compatible ZIP creation (`--dist <out.zip> [opts]`), FDT/DTB patching (`--dtb <file> [test|print|patch] [-f]`), standalone AVD/initramfs `ramdisk.img` patching & injection (`--patch-ramdisk <ramdisk.img> [--backup|--restore] [--init <busybox>] [--add-module <mod.ko>] [--add <cpio_path> <file> [mode]]`), Android Dynamic Partitions `super.img` (`--lpunpack`, `--lpmake`, `--lpadd`), AVB 2.0 flag/hash updating, RSA signing & footer management (`--vbmeta <file> [status|disable|restore|update-hash|make|resign|add-hash-footer|erase-footer]`), dynamic ELF64 kernel module symbol auditing (`--mod-audit <mod.ko> [sym]`), ARM32 `zImage` unpack/repack with GOT/LC0/LC1 relocation (`--zimage <info|unpack|repack>`), Android `BootSignature` v1 & AVB 2.0 verification (`--sign` / `--verify`), and ChromeOS `futility` kernel block signing (`--sign-cros`).

```bash
# Check image or live partition build status
busybox aimg --build-status /dev/block/by-name/boot_a

# Convert image to userdebug and enable insecure root adb
busybox aimg --set-build-type /dev/block/by-name/boot_a userdebug
busybox aimg --set-debuggable /dev/block/by-name/boot_a 1
busybox aimg --set-insecure-adb /dev/block/by-name/boot_a 1

# Extract partition from OTA payload.bin
busybox aimg -e payload.bin boot boot.img
```

---

#### `simg2img` & `img2simg`
Zero-dependency Android Sparse Image (`0xed26ff3a`) conversion and compression suite.

* **`simg2img <sparse_1> [sparse_2 ...] <out_raw_image>`**:
  * Unpacks Android sparse images into raw partition images (`ext4`, `erofs`, `f2fs`).
  * **Multi-Chunk Fastboot/OTA Concatenation**: Automatically stitches split sparse chunks (e.g., `system.img.sparsechunk.0 .. N`) into a single raw file.
  * **Sparse Hole Optimization**: Uses `lseek()` for `CHUNK_TYPE_DONT_CARE` chunks on seekable files to create sparse filesystem extents, avoiding physical disk block allocation.
  * **Block Device Streaming**: Automatically detects block device targets (`/dev/block/by-name/...`) and non-seekable pipes, streaming zero-filled buffers safely.

* **`img2simg [-c] [-v] [-b BLOCK_SIZE] <raw_image> <sparse_image>`**:
  * Compresses raw partition images into Android sparse format for Fastboot / `fastbootd` flashing.
  * **Memory-Bus Block Analysis**: Evaluates 4 KB blocks using 64-bit vector checks to identify unallocated holes (`DONT_CARE`) and repeating words (`FILL`).
  * **Chunk Coalescing**: Merges contiguous identical blocks into compact 12-byte headers.
  * `-c`: Computes and appends CRC32 checksum chunk.
  * `-v`: Prints verbose block breakdown and compression ratios.
  * `-b <size>`: Custom block size (default: 4096).

```bash
# Decompress split fastboot sparse chunks into raw partition image
busybox simg2img system.img.sparsechunk.* system_raw.img

# Compress raw partition image into Android sparse image with metrics
busybox img2simg -v -c vendor_patched.img vendor.simg
```

---

#### `mksquashfs`, `sqfstar`, `unsquashfs` & `sqfscat`
Upstream `squashfs-tools` (4.7.5) integrated natively into BusyBox for creating, inspecting, streaming, and extracting SquashFS compressed read-only filesystem images without requiring kernel `mount`.

* **Supported Compressors**: `gzip` (default), `lz4`, `xz`, `zstd`, and `lzo` (when built against target `liblzo2`, enabled in `bin/busybox-arm64`).
* **`mksquashfs` & `sqfstar`**: Creates SquashFS images from directories (`mksquashfs`) or streamed tar archives (`sqfstar`), preserving extended attributes (`security.selinux` / `XATTR_SUPPORT`), block sizes (`-b`), UID/GID ownership (`-all-root`), and fragment deduplication.
* **`unsquashfs` & `sqfscat`**: Lists (`-l`, `-ll`), inspects superblocks (`-s`), extracts (`-d DIR`, `-no-xattrs` when unprivileged), or streams files to `stdout` (`sqfscat` / `unsquashfs -cat`).

```bash
# Create a SquashFS image with zstd compression (run -help for full upstream syntax)
busybox mksquashfs rootfs_dir out.sqfs -comp zstd -noappend

# Inspect superblock and list contents
busybox unsquashfs -s out.sqfs
busybox unsquashfs -ll out.sqfs

# Extract image or stream a single file directly to stdout
busybox unsquashfs -d extracted_dir out.sqfs
busybox sqfscat out.sqfs /etc/hosts
```

---

#### `tune2fs`, `resize2fs` & `fsck.f2fs` (alias: `dump.f2fs`)
Zero-dependency ext2/ext3/ext4 and F2FS live/offline filesystem inspection, tuning, online resizing, and safe metadata repair tools.

* **`tune2fs [-l] [-f] [-c MAX] [-C CNT] [-i DAYS] [-e ACTION] [-m PCT] [-L LABEL] [-U UUID] [-O [^]FEAT,...] BLOCKDEV`**:
  * `-l`: Inspects ext2/ext3/ext4 superblocks, 64-bit block counts, decoded feature flags (`metadata_csum`, `64bit`, `extent`, `flex_bg`, `encrypt`), and validates `s_checksum` CRC32c.
  * Modifies labels (`-L`), UUIDs (`-U random|clear|<uuid>`), reserved block percentage (`-m`), error behavior (`-e continue|remount-ro|panic`), mount counts (`-c`, `-C`, `-i`), and feature flags (`-O`), automatically recalculating `metadata_csum` CRC32c.
* **`resize2fs [-f] [-p] [-P] DEVICE [SIZE]`**:
  * `-P`: Reports current filesystem block count, block size, mount point, and backing device/image capacity.
  * Performs atomic online ext4 expansion on mounted filesystems (e.g., `/data` or loop-mounted container images) via `EXT4_IOC_RESIZE_FS`.
* **`fsck.f2fs` / `dump.f2fs [-f] [-p] [-y] [-n] [-v] BLOCKDEV`**:
  * Validates primary and backup F2FS superblocks (`0xF2F52010`) and Checkpoint Pack 1 & 2 CRC32 checksums and versions.
  * `-f` / `-p` / `-y`: Restores corrupt primary/backup superblocks and clears `CP_ERROR_FLAG` / `CP_FSCK_FLAG` in the active checkpoint with CRC32 recalculation.

```bash
# Inspect ext4 superblock and verify metadata_csum CRC32c
busybox tune2fs -l /dev/block/by-name/userdata

# Query ext4 capacity and perform online resize on mounted filesystem
busybox resize2fs -P /dev/block/by-name/userdata
busybox resize2fs /dev/block/by-name/userdata

# Inspect F2FS superblock/checkpoints or perform safe metadata repair
busybox fsck.f2fs -v /dev/block/by-name/userdata
busybox fsck.f2fs -f /dev/block/by-name/userdata
```

---

#### `dtc`
Zero-dependency Flattened Device Tree (FDT v17) compiler and decompiler (`dts` ↔ `dtb`).

* `dtc [-I dts|dtb] [-O dts|dtb] [-o OUTFILE] [-q] [-f] [INFILE]`
* Auto-detects input format (`0xd00dfeed` → `dtb`, otherwise `dts`) and defaults `-o` to `stdout`.
* Supports `/dts-v1/;`, `/memreserve/`, node labels, `&phandle` reference resolution, string lists, cell arrays (`<...>`), and byte arrays (`[...]`).

```bash
# Decompile binary DTB to human-readable DTS
busybox dtc -I dtb -O dts -o devicetree.dts devicetree.dtb

# Compile modified DTS back to binary DTB
busybox dtc -I dts -O dtb -o devicetree.dtb devicetree.dts
```

---

### 2. Binary Engineering, Inspection & In-Memory Execution

#### `fexec` (alias: `memrun`)
Executes binaries directly from anonymous memory file descriptors (`memfd_create` + `fexecve`) without writing executables to storage.

* `-n NAME`: Customize anonymous memory file descriptor / process name (default: basename of target).
* Supports streaming executables from stdin via `-`.
* Optional memory sealing (`-s`) prevents post-write descriptor modification.
* Custom `argv[0]` spoofing (`-a`).

```bash
# Execute binary streamed over SSH or pipeline directly in RAM
cat my_tool | busybox fexec -n worker -s -a "[kworker/u:0]" - arg1 arg2
```

---

#### `readelf`
Standalone on-device ELF binary parser. Displays headers, program headers, sections, symbols, notes, and relocations for ELF32/ELF64 executables, shared libraries, and `.ko` modules.

* `-h`: Display ELF file header.
* `-l`: Display program headers (segments).
* `-S`: Display section headers.
* `-s`, `--dyn-syms`: Display symbol tables (`.symtab`, `.dynsym`).
* `-d`: Display dynamic section tags (`DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`).
* `-p <sec>` / `-x <sec>`: Dump section contents as strings or hex.

```bash
busybox readelf -h -l -d /system/bin/app_process64
```

---

#### `patchelf` (alias: `termux-elf-cleaner`)
In-place ELF binary modification utility for adjusting dynamic sections, loaders, and segment page-size alignment.

* `--set-interpreter <path>`: Modify `PT_INTERP` dynamic linker path.
* `--set-soname <name>`: Update `DT_SONAME`.
* `--set-rpath <path>` / `--remove-rpath`: Modify or strip `DT_RPATH` / `DT_RUNPATH`.
* `--replace-needed <old> <new>`: Swap shared library dependencies.
* `--page-size <4k|16k|64k>`: Re-align `PT_LOAD` segments for modern Android 16 KB page-size kernels.
* `--clean-for-android`: Strips unsupported dynamic tags for the target Android API level.
* `--api-level <NN>`: Target Android API level used with `--clean-for-android` (default: `21`).

```bash
# Re-align native library for Android 15 16KB page-size support
busybox patchelf --page-size 16k libnative.so

# Clean ELF dynamic section for Android target
busybox patchelf --clean-for-android --api-level 30 libcustom.so
```

---

#### `ksyms` (alias: `kallsyms`)
Kernel symbol, struct offset, and hardware boundary inspection tool operating without `/proc/kallsyms`, `/proc/kcore`, BTF debuginfo, or external modules by analyzing running process memory, architectural CPU registers, live vDSO ELF streams, and machine-code disassembly.

* Dynamic kernel symbol lookup with address resolution.
* Struct member tracing: queries probed struct offsets (`-T, --struct <name>`, `-M, --member <name>`).
* Hardware memory boundaries and cache geometry (`-B`).
* Live vDSO symbol and machine code disassembly (`-v`).
* Syscall timing benchmark measuring cycle latency (`-t`).

```bash
# Query kernel struct member offset
busybox ksyms --struct task_struct --member cred

# Display kernel memory layout boundaries
busybox ksyms -B
```

---

#### `nm`, `objdump`, `objcopy`, `size`, `ranlib`, `ar`, `addr2line`, `c++filt`, `strip`, `file`
Standard ELF, DWARF, and `ar` archive binutils compiled natively with zero GPLv3/libbfd dependencies:
* **`nm`**: Lists symbol tables from object files, static libraries, and kernel modules (`-C` enables C++ demangling via `c++filt`).
* **`objdump`**: Disassembles executable sections and inspects raw object contents.
* **`objcopy`**: Translates and edits ELF32/ELF64 object files, extracts raw binary payloads (`-O binary`), wraps raw blobs (`-I binary -B <arch> -O <elf>`), splits debuginfo (`--only-keep-debug` / `--add-gnu-debuglink`), and adds/dumps/renames/removes sections.
* **`size`**: Reports section and segment sizes in Berkeley (`-B`), SysV (`-A`), and GNU (`-G`) formats across ELF objects and `.a` archives (`-t`, `--common`, `-d/-o/-x`).
* **`ar` & `ranlib`**: Creates/extracts `.a` archives (`ar rc`) and generates SVR4/GNU `/` or `/SYM64/` symbol index tables (`ranlib`) preserving `//` longnames.
* **`addr2line`**: Resolves code addresses to `file:line`, function names (`-f`), DWARF inline call chains (`-i`), and demangled signatures (`-C`) across DWARF v2–v5 debuginfo with `.symtab`/`.dynsym` fallback.
* **`c++filt`**: Upstream `libiberty` (GPLv2+) Itanium V3 C++ symbol demangler (`-p`, `-t`, `-n`, `-_`, stream or CLI arguments).
* **`strip`**: Removes symbols, debug sections, and notes (`.comment`, `.note*`, `.eh_frame`).
* **`file`**: Identifies file types and ELF architectures.

```bash
# List dynamic or demangled symbols from shared library / object
busybox nm -D -C libnative.so

# Report section sizes in Berkeley or SysV formats
busybox size -B -t libfoo.a
busybox size -A prog

# Create and index static archive for linking
busybox ar rc libfoo.a foo.o bar.o
busybox ranlib libfoo.a

# Split debuginfo and extract raw section payload
busybox objcopy --only-keep-debug prog prog.debug
busybox objcopy --strip-all prog
busybox objcopy --add-gnu-debuglink=prog.debug prog
busybox objcopy -O binary -j .rodata prog rodata.bin

# Resolve DWARF file:line and inline stack for address
busybox addr2line -e prog -f -C -i -p 0x4004b0

# Demangle Itanium V3 C++ symbols from CLI or stdin
busybox c++filt _ZN4demo4Calc7computeEii

# Disassemble machine code in .text section
busybox objdump -d /system/bin/app_process64

# Strip unneeded debug symbols and notes
busybox strip --strip-unneeded libnative.so

# Identify ELF architecture and link properties
busybox file /system/bin/init
```

---

### 3. Android Platform, SELinux & Diagnostics

#### `resetprop`
Shared-memory Android system property mutator. Manipulates `/dev/__properties__/` trie pages directly, bypassing Android `/init` write-once restrictions on `ro.*` properties without linking against Bionic libc.

* Direct trie traversal across context files (`u:object_r:*_prop:s0`).
* `(no args)`: Lists all properties formatted alphabetically as `[NAME]: [VALUE]`.
* `-p`, `--persist`: Persists modifications to storage (`/data/property/persistent_properties` Protobuf on Android 9+ or `/data/property/<name>`).
* `--adbd-root`: Sets `ro.debuggable=1`, `ro.secure=0`, and `ro.build.type=userdebug` in shared RAM and restarts `adbd` as UID 0 (`root`).

```bash
# Override a read-only property in memory
busybox resetprop ro.build.type userdebug

# Persist a property across reboots
busybox resetprop -p persist.vendor.debug.flag 1

# Delete a property node
busybox resetprop -d ro.custom.prop

# Switch adbd daemon to root mode
busybox resetprop --adbd-root
```

---

#### `getprop` & `setprop`
Native implementations for querying and modifying Android system properties: `getprop` memory-maps and traverses `/dev/__properties__/` trie structures directly for lockless reads, while `setprop` dispatches property change requests via `/dev/socket/property_service` (cannot modify `ro.*`; use `resetprop` for read-only properties).

* **`getprop [-Z] [NAME [DEFAULT]]`**:
  * `(no args)`: Lists all properties sorted as `[NAME]: [VALUE]`.
  * `NAME [DEFAULT]`: Queries `NAME`, returning `DEFAULT` if unset.
  * `-Z`: Displays the property's SELinux security context instead of its value.
* **`setprop NAME VALUE`**: Sends `PROP_MSG_SETPROP2`/`PROP_MSG_SETPROP` packets over `/dev/socket/property_service` to trigger `.rc` actions.

```bash
# Query system property and SELinux context with fallback default
busybox getprop ro.build.type unknown
busybox getprop -Z ro.build.type

# Set mutable property via init property service
busybox setprop debug.stagefright.omx 1
```

---

#### `run-as`
Executes a shell or command inside an Android application's UID, supplementary GIDs (e.g., `inet`), and private data directory by parsing `/data/system/packages.list`. When invoked as root (`sudo`), permits entering non-debuggable release packages such as `com.termux`.

* `-u, --user N`: Target Android user/profile ID (`target_uid = N * 100000 + app_id`, default: `0`).
* `-z, --secontext`: Dynamically probes a running process matching `target_uid` from `/proc/<pid>/attr/current` and applies its SELinux domain + MCS categories via `setcon()` (falls back to `u:r:runas_app:s0`).
* `-Z, --context CTX`: Applies an explicit SELinux security context before `execvp()`.
* `-d, --debuggable`: Strictly enforces `debuggable=1` even when run as root.
* `-E, --preserve-env`: Preserves caller `HOME` instead of setting it to the package data directory.
* `-s, --shell SHELL`: Overrides default shell when `COMMAND` is omitted (default: `/system/bin/sh`).

```bash
# Enter com.termux UID and private data directory as root
sudo busybox run-as com.termux sh -c 'id; pwd; ls files'

# Transition into com.termux's active SELinux domain and MCS categories
sudo busybox run-as -z com.termux id
```

---

#### `sepolicy`
SELinux policy inspection and live kernel policy injection tool.

* `-l`, `--live`: Read policy from `/sys/fs/selinux/policy` and write modified rules directly to `/sys/fs/selinux/load`.
* Live rule modification (CLI arguments or piped via `stdin`): `allow`, `auditallow`, `dontaudit`, `permissive`, `enforce`, `typeattribute`, `type_transition <source> <target> <class> <default_type>`.
* `-d`, `--dump`: Dumps policy statistics (version, types, classes, permissive domains).

```bash
# Add live SELinux allow and type_transition rules directly into the running kernel
busybox sepolicy -l allow su init process transition
busybox sepolicy -l type_transition init shell_exec process su

# Put a domain into permissive mode live
busybox sepolicy -l permissive my_daemon
```

---

#### `getenforce`, `setenforce` & `selinuxenabled`
SELinux enforcement mode query and modification utilities operating directly against `/sys/fs/selinux/enforce` with zero external library dependencies.

* **`getenforce`**: Queries running kernel SELinux enforcement status (`Enforcing`, `Permissive`, or `Disabled`).
* **`setenforce <1|0|Enforcing|Permissive>`**: Toggles running kernel SELinux mode.
* **`selinuxenabled`**: Returns exit status `0` if SELinux is active in the running kernel, `1` otherwise.

```bash
# Check if SELinux is active
busybox selinuxenabled && echo "SELinux is active"

# Query current SELinux mode
busybox getenforce

# Toggle SELinux to permissive mode
busybox setenforce 0
```

---

#### `selinuxmon`
Pure event-driven (`epoll_wait(..., -1)`, zero polling) SELinux netlink and AVC denial monitor.

* Listens on `NETLINK_SELINUX` (`SETENFORCE` / `POLICYLOAD`), `NETLINK_AUDIT` (`AUDIT_AVC` / `AUDIT_SELINUX_ERR`), and optional `/dev/kmsg` (`-k`).
* `-E 0|1`: Enforce-lock — automatically restores `/sys/fs/selinux/enforce` on flip.
* `-d`: Show enforced denials only (skip `permissive=1`).
* `-s SCONT` / `-t TCONT` / `-c CLASS` / `-p COMM`: Filter AVC events by source/target context, class, or comm.
* `-1` / `-j` / `-q`: Print current status and exit (`-1`), JSON-lines (`-j`), or quiet (`-q`), with `SELINUXMON_*` hook execution.

```bash
# Lock SELinux enforcing=0 and log AVC denials as JSON
busybox selinuxmon -E 0 -k -j
```

---

#### `procmon`
Netlink process event monitor (`NETLINK_CONNECTOR` `CN_IDX_PROC`) & OOM immunity daemon.

* `-p NAMES`: Comma-separated (or repeatable) process/applet names to grant OOM immunity.
* `-C`: Auto-protect `busybox nspawn` supervisors and container PID 1.
* `-O SCORE`: Write `SCORE` to `/proc/<pid>/oom_score_adj` (default: `-1000`).
* `-k NAMES` / `-P PARENTS`: Watchdog to `SIGKILL` denied child processes (optionally scoped by parent comm).
* `-e` / `-1` / `-j` / `-q`: Emit exit events (`-e`), initial `/proc` scan only (`-1`), JSON-lines (`-j`), and `PROCMON_*` hooks.

```bash
# Protect nspawn containers and named daemons with oom_score_adj=-1000
busybox procmon -C -p tailscaled,nginx -q
```

---

#### `sendevent`
Direct Linux input event injector for testing touches, key presses, and hardware button events via `/dev/input/event*`.

```bash
# Inject Power key press (KEY_POWER = 116, EV_KEY = 1)
busybox sendevent /dev/input/event1 1 116 1
busybox sendevent /dev/input/event1 0 0 0
busybox sendevent /dev/input/event1 1 116 0
busybox sendevent /dev/input/event1 0 0 0
```

---

#### `log`
Sends messages directly into Android's kernel/userspace `logcat` buffers.

* `-b <buffer>`: Target buffer (`main`, `radio`, `events`, `system`, `crash`, `kernel`).
* `-p <priority>`: Priority level (`v`, `d`, `i`, `w`, `e`, `f`).
* `-t <tag>`: Custom log tag.

```bash
busybox log -b main -p i -t "early_boot" "Payload staging complete"
```

---

#### `klog`
High-resolution kernel ring-buffer watcher and live stream monitor with microsecond delta-timing, subsystem tag filtering, and ANSI priority coloring.

* Displays delta elapsed time `[ 11.729733 (+ 0.000203s)]` between consecutive kernel messages for latency profiling.
* `-f`, `--follow`: Continuous streaming follow mode via `/dev/kmsg`.
* `-s <subsystems>`: Filter messages matching comma-separated subsystem tags (e.g. `-s sucompat,kroot,binder,init`).
* `-c`, `--clear`: Clear the kernel ring buffer (`klogctl(SYSLOG_ACTION_CLEAR)`).
* `--color` / `--no-color`: Force ANSI priority coloring on / off (red for err/crit/emerg, yellow for warning, cyan for notice, white for info, dim for debug).

```bash
# Follow live kernel log filtering for sucompat and binder events
busybox klog -f -s sucompat,binder

# Dump kernel messages with microsecond delta-timing and ANSI color
busybox klog --color
```

---

### 4. Zero-Dependency Android Binder IPC Suite

A complete pure C `/dev/binder` driver client suite with zero Android C++ framework dependencies (`libbinder.so`, `libc++.so`, `libutils.so`). Directly drives kernel Binder `ioctl` transactions (`BINDER_WRITE_READ`), parcel wire serialization, reference counting, and IPC handle lifecycles.

#### `servicelist`
Enumerates registered Binder services and resolves their live status, handle assignments, interface descriptors, and IPC round-trip latency.

* `-d <dev>`: Target binder device node (default: `/dev/binder`, supports `/dev/hwbinder`, `/dev/vndbinder`).
* `-i`: Resolve AIDL interface descriptor (e.g., `android.app.IActivityManager`) via `_NTF` (`0x5f4e5446`).
* `-p`: Measure round-trip ping latency in microseconds via `_PNG` (`0x5f504e47`).

```bash
# List all registered Binder services with interface descriptors and ping latency
busybox servicelist -i -p

# Query hardware binder node
busybox servicelist -d /dev/hwbinder -i
```

---

#### `binder_ping`
Probes Binder context manager (`servicemanager` at handle 0) or specific registered services to verify process responsiveness.

* `-d <dev>`: Target binder device node.
* `[service]`: Optional service name. If omitted, pings `servicemanager`. If specified, resolves service handle via `checkService` (opcode 3), acquires handle reference, queries interface descriptor, sends `_PNG`, and reports latency.

```bash
# Ping servicemanager handle 0
busybox binder_ping

# Ping SurfaceFlinger compositor and display latency
busybox binder_ping SurfaceFlinger

# Ping ActivityManager
busybox binder_ping activity
```

---

#### `binder_dump`
Standalone, zero-dependency `dumpsys` replacement. Fetches service diagnostic state by passing `STDOUT_FILENO` as a `BINDER_TYPE_FD` object directly across the Binder driver.

* `-d <dev>`: Target binder device node.
* Zero memory copies or intermediate socket pipes: the kernel translates stdout directly into the target process's file descriptor table (`binder_translate_fd`).
* Supports passing arbitrary dump arguments (e.g. `--proto`, `--brief`, `all`).

```bash
# Dump SurfaceFlinger compositor state directly to stdout
busybox binder_dump SurfaceFlinger

# Dump Android process memory breakdown
busybox binder_dump meminfo

# Pass arguments to service dump
busybox binder_dump activity services
```

---

#### `binder_call`
Command-line AIDL transaction dispatcher. Formats typed parcel arguments, dispatches transactions to specified services, and decodes transaction reply parcels.

* **Syntax**: `binder_call [-d <dev>] <service|0> <opcode> [type val ...]`
  * `<service|0>`: Registered service name (e.g., `batterystats`, `SurfaceFlinger`), or `0` / `servicemanager` for context manager. Note: `binder_call` automatically queries and writes the AIDL interface descriptor token via `_NTF`.
  * `<opcode>`: AIDL transaction code (`1` for standard first method, etc.).
* `-d <dev>`: Target binder device node (default: `/dev/binder`).
* Argument types:
  * `i32 <val>`: 32-bit signed integer.
  * `i64 <val>`: 64-bit signed integer.
  * `s16 <str>`: UTF-16 String16.
  * `utf8 <str>`: UTF-8 string.
  * `null`: Null object pointer.
  * `fd <path>`: Passes opened file descriptor object (`BINDER_TYPE_FD`) from file path.
* Automatically decodes AIDL exception status codes (`EX_NONE`, `EX_SECURITY`, `EX_BAD_PARCELABLE`, `EX_ILLEGAL_ARGUMENT`, `EX_NULL_POINTER`, `EX_ILLEGAL_STATE`, `EX_NETWORK_MAIN_THREAD`, `EX_UNSUPPORTED_OPERATION`, `EX_SERVICE_SPECIFIC`).
* Prints formatted hex and ASCII parcel reply dumps with word-aligned offsets.

```bash
# Query servicemanager (handle 0) listServices (opcode 6, dump_priority 15)
busybox binder_call 0 6 i32 15

# Call service method on battery stats with arguments
busybox binder_call batterystats 1 i32 0
```

---

### 5. Networking & Debugging

#### `adb`
Native Android Debug Bridge client with wireless debugging discovery and control.

* `-s <host:port>`: Target a specific ADB device endpoint.
* Wireless debugging auto-discovery and pairing (`pair`, `connect`, `disconnect`).
* Device enumeration and status (`devices [-l]`, `status`).
* Interactive shell execution (`shell`).
* File synchronization (`push`, `pull`).
* Device key generation (`keygen`).

```bash
# Connect to Android wireless debugging port
busybox adb connect 192.168.1.50:5555

# List connected devices and execute remote shell
busybox adb devices -l
busybox adb shell id
```

---

#### `tailscale`
Native C Tailscale CLI speaking `tailscaled` LocalAPI (`/localapi/v0/...`) over Unix domain sockets (`/data/tailscale/tailscaled.sock`, `/var/run/tailscale/tailscaled.sock`, or `--socket` / `TS_SOCKET`).

* `up`: Connect to Tailscale (supports `--adb` TCP serve + iptables hardening, `--auth-key`, `--hostname`, etc.).
* `down` / `logout`: Disconnect or expire current node key.
* `status [--json] [--active] [--peers=false]`: Show `tailscaled` and peer status.
* `ip [-1|-4|-6]`, `ping <host|ip>`, `serve [status|reset|--tcp <port> <dst>]`, `netcheck`, and `version [--daemon] [--json]`.

```bash
busybox tailscale status --active
busybox tailscale ip -4
```

---

#### `ipmon`
Plug-and-play IPv4/IPv6 `NETLINK_ROUTE` change event monitor.

* `-4` / `-6` / `-l` / `-r`: Filter IPv4, IPv6, link up/down (`-l`), or route (`-r`) events.
* `-g` / `-D` / `-F` / `-S`: Global-scope only (`-g`), deduplicate (`-D`), flush stale routes/neighbors (`-F`), initial `RTM_GETADDR` sync (`-S`).
* `-i IFACE` / `-H PROC` / `-u URL`: Interface filter, direct `SIGHUP` via `/proc` on `NEWADDR`, or native HTTP(S) GET trigger.
* `-j` / `-1` / `-n COUNT`: JSON-lines output and `IPMON_*` hook execution.

```bash
# Reload nginx whenever a global IPv6 address changes on rmnet_data0
busybox ipmon -6 -g -D -i rmnet_data0 -H nginx
```

---

#### `firewallmon`
Idempotent IPv4 (`iptables`) / IPv6 (`ip6tables`) INPUT firewall enforcer and `NETLINK_ROUTE` self-healing monitor.

* `-4 PORTS` / `-6 PORTS`: Loopback-only TCP ports (defaults: `5555,80,443,8080,3001` IPv4; `5555,80,8080,3001` IPv6).
* `-p PORT` / `-c N` / `-r RATE` / `-b BURST`: Rate-limit public IPv6 TCP port (default `443`, `25` conns/IP, `30/sec` SYN, burst `60`).
* `-1` / `-d` / `-n` / `-i SECS` / `-j`: One-shot (`-1`), delete rules (`-d`), dry-run (`-n`), periodic verify (`-i`), JSON output (`-j`), and `FIREWALLMON_*` hooks.

```bash
# Enforce rules once or monitor netlink to self-heal against netd flushes
busybox firewallmon -1
busybox firewallmon -i 30 -q
```

---

#### `portsmon`
Pure event-driven (`epoll_wait(..., -1)`) kernel socket `bind()` / port monitor on `NETLINK_CONNECTOR` (`CN_IDX_PORTS=2`).

* `-a PORTS`: Comma-separated allowed TCP/UDP ports.
* `-K`: Automatically `SIGKILL` processes binding ports not in `-a PORTS`.
* `-u` / `-p COMM` / `-j` / `-q`: Unauthorized-only (`-u`), process filter (`-p`), JSON output (`-j`), and `PORTSMON_*` hooks.

```bash
busybox portsmon -a 80,443,5555 -u -j
```

---

### 6. Hardware Bus, Silicon Probing & Linux GPIO (Character Device v2/v1 ABI)

#### `i2c-tools` (`i2cdetect`, `i2cdump`, `i2cget`, `i2cset`, `i2ctransfer`)
Zero-dependency I2C hardware bus inspection suite for direct Qualcomm SoC, PMIC, fuel gauge, and touchscreen debugging over `/dev/i2c-*`.

* **`i2cdetect`**:
  * `-l`: Enumerate all registered I2C adapters and bus numbers (e.g., Qualcomm `Geni-I2C`).
  * `-y [-a] [-q|-r] <bus_num> [first last]`: Non-interactive address scan detecting connected slave devices (`0x03` - `0x77`). Reports active devices with probe addresses or `UU` if already bound by a kernel driver.
  * `-F <bus_num>`: Displays adapter hardware functionality flags (SMBus Quick, Read/Write Byte, Block Data, I2C transfer).
* **`i2cdump`**: Hexdumps device register banks (0x00 - 0xFF) in byte (`b`), word (`w`), or block (`i`) modes.
* **`i2cget`**: Reads single registers or byte arrays directly from target slave addresses.
* **`i2cset`**: Writes single or block values to target registers with optional mask and readback verification.
* **`i2ctransfer`**: Executes atomic multi-message I2C read/write transaction sequences in a single ioctl.

```bash
# List available I2C busses on SoC
busybox i2cdetect -l

# Scan I2C bus 1 for connected PMIC, fuel gauge, and touchscreen chips
busybox i2cdetect -y 1

# Read single byte from PMIC register 0x10 at address 0x56
busybox i2cget -y 1 0x56 0x10

# Hexdump all registers of battery fuel gauge (e.g. SMB1360 / BQ25601 at 0x55)
busybox i2cdump -y 1 0x55 b
```

---

#### `gpio-tools` (`gpiodetect`, `gpioinfo`, `gpioget`, `gpioset`, `gpiomon`)
High-performance character device GPIO controller and line manipulation suite utilizing the modern Linux `/dev/gpiochip*` ioctl ABI with automatic dual-ABI fallback (GPIO v2 ioctls on Linux 5.10+ / mainline, v1 on Linux 4.19 / Android).

* **`gpiodetect`**:
  * Discovers all GPIO chips in `/dev/gpiochip*`.
  * Reports chip device names, controller labels (e.g., `400000.pinctrl`, `1c40000.qcom,spmi:qcom,pm6125@0`), and total line counts.
* **`gpioinfo [gpiochip...] [line...]`**:
  * Displays real-time kernel line state: direction (`input`/`output`), active-low, drive flags (`open-drain`, `open-source`), bias (`pull-up`, `pull-down`), and active kernel consumer labels (`consumer="volume_up"`).
* **`gpioget [-l] <gpiochip> <line...>`**:
  * Reads logical or physical values (`0` or `1`) across one or multiple pins simultaneously in a single atomic ioctl.
  * `-l`: Active-low inversion.
* **`gpiomon [-r] [-f] [-l] [-U] [-u DRV[:DEV]] <gpiochip> <line>`**:
  * Real-time hardware edge transition monitor with nanosecond timestamp precision.
  * Captures rising (`-r`), falling (`-f`), or both edge transitions with zero CPU polling via kernel event queues.
  * **Dynamic Driver Unbind & Auto-Restore (`-U` / `-u`)**: Unbinds the in-kernel consumer driver (e.g., `gpio-keys`) from `/sys/bus/<bus>/drivers/<driver>/unbind` to release the pin, monitors hardware interrupts, and restores the driver binding via signal handlers and `atexit` when monitoring exits. Supports auto-detecting consumer drivers (`-U`) or explicit `[DRIVER[:DEVICE]]` overrides (`-u DRV`).
* **`gpioset [-l] [-m MS] [-t] <gpiochip> <line=val...>`**:
  * Drives output pins directly from userland with optional active-low (`-l`), state hold duration (`-m`), or continuous toggle square-wave mode (`-t`).

```bash
# Discover all SoC and PMIC GPIO controllers
busybox gpiodetect

# Query line information for SPMI PMIC controller
busybox gpioinfo gpiochip1

# Read SoC GPIO pin values (e.g., lines 0 through 3)
busybox gpioget gpiochip0 0 1 2 3

# Monitor real-time Volume Up button edge interrupts with automatic kernel driver unbind & restore
busybox gpiomon -u gpio-keys gpiochip1 4

# Toggle test pin every 500ms
busybox gpioset -t -m 500 gpiochip0 12=1
```

---

### 7. Mobile Display Switcher & Hardware GPU/Framebuffer Suite

#### `displayswitch` (aliases: `fbswitch`, `fbtools`)

Display environment switcher and hardware GPU/framebuffer coordination tool designed for switching display output between Android (SurfaceFlinger) and native Linux mobile desktop environments (Xorg, Phoc, Phosh, Wayland).

`displayswitch` provides deterministic process lifecycle coordination, display descriptor leasing, SMPTE test pattern generation, backlight management, and VRAM capture across both **DRM/KMS** (`/dev/dri/card0`) and legacy **FBDEV** (`/dev/graphics/fb0`) pipelines.

* **`displayswitch status` / `info`**:
  * Probes active display pipeline (DRM/KMS dumb buffers, connectors `DSI-1`/`eDP`, or FBDEV resolution, virtual panning, bpp, and VRAM size).
  * Enumerate GPU acceleration device nodes (`/dev/kgsl-3d0` Adreno, `/dev/dri/renderD128`, `/dev/mali0`).
  * Reports screen backlight level and sysfs hardware interface.
  * Audits display device locks (`/proc/*/fd`) identifying the active owner (e.g. `composer-servic`, `surfaceflinger`, `Xorg`).
  * Inspects `system_server`, `surfaceflinger`, and HAL execution states.
* **`displayswitch linux` / `to-linux`**:
  * Halts Android display pipeline (`SIGSTOP` on `system_server` to prevent Watchdog abort, and stops `surfaceflinger`, `vendor.qti.hardware.display.composer`, `vendor.hwcomposer*`, `display-color-hal`, `audioserver`).
  * Awaits release of `/dev/dri/card0` / `/dev/graphics/fb0` descriptors.
  * Configures LCD backlight brightness and unblanks display controller.
  * Clears VRAM to dark slate (`#181818`) and triggers a hardware display refresh and page-flip to hand off a blank frame to Linux compositors (Phoc/Weston/Xorg).
* **`displayswitch android` / `to-android`**:
  * Terminates Linux desktop compositors (`phoc`, `phosh`, `Xorg`, `squeekboard`).
  * Resumes `system_server` via `SIGCONT`.
  * Restores Hardware Composer HALs and SurfaceFlinger display server.
  * Dismisses lockscreen keyguard, wakes display, and transitions directly to Android Home launcher.
* **`displayswitch test`**:
  * Renders SMPTE 8-color test bars and grayscale ramp directly into hardware VRAM (via DRM dumb buffer or FBDEV mmap).
* **`displayswitch clear [HEX]`**:
  * Fills screen VRAM with a solid hex color (e.g., `000000` black, `FF0000` red, `00FF00` green).
* **`displayswitch kick`**:
  * Triggers immediate hardware display refresh, unblanking, and panning page-flip.
* **`displayswitch backlight [PCT]`**:
  * Reads current backlight brightness percentage or sets target brightness (`0-100%` or raw value).
* **`displayswitch dump [FILE.ppm]`**:
  * Captures live screen VRAM directly to an uncompressed standard PPM (Portable Pixmap) image file.

```bash
# Audit display pipeline, GPU nodes, and process locks
busybox displayswitch status

# Render SMPTE 8-color test pattern directly to physical screen
busybox displayswitch test

# Set screen backlight to 60%
busybox displayswitch backlight 60%

# Clear display to solid navy blue
busybox displayswitch clear 001133

# Transition mobile display environment to Linux desktop
busybox displayswitch linux

# Restore physical screen back to Android UI
busybox displayswitch android

# Dump current framebuffer to image
busybox displayswitch dump /data/local/tmp/screenshot.ppm
```

---

### 8. Mobile SoC Silicon Engine

#### `socprobe` (aliases: `socreg`, `regprobe`, `pllprobe`)

AArch64 CPU diagnostic and Qualcomm SoC hardware reference suite. Combines live EL0 inline assembly instruction probes and cycle-timing loops with a compiled-in multi-generational Qualcomm silicon architecture catalog (spanning entry-level Snapdragon 439 / MSM8937 / PM6125 through modern Snapdragon platforms)—requiring zero filesystem endpoints (`/proc`, `/sys`) or `/dev/mem` access.

Unprivileged EL0 execution cannot directly read physical MMIO registers or execute `SMC`/`HVC` calls without kernel driver mediation. Subcommands are divided into **Live EL0 Hardware Probes** (direct CPU register and timer queries with `SIGILL` trap handlers) and the **In-Memory Silicon Database** (offline architectural registers, clock trees, and PMIC equations).

##### Live Architectural Probes (EL0 Assembly & Timers)

* **`socprobe status` / `info`**: Silicon telemetry overview: CPU implementer/part, exception level, hardware crystal frequency (`CNTFRQ_EL0`), live measured core clock, and platform summary.
* **`socprobe cpu`**: Inline assembly register audit with `SIGILL` trap recovery: `MIDR_EL1` (via kernel emulation), `CTR_EL0` (D-Cache/I-Cache line sizes), `DCZID_EL0`, `ID_AA64ISAR0/1_EL1`, `CNTFRQ_EL0`, and `CNTVCT_EL0`.
* **`socprobe pll`**: Real-time CPU core clock frequency dynamically measured via unrolled assembly loops against `CNTVCT_EL0` / `CNTFRQ_EL0` cycle deltas.
* **`socprobe pmu` / `perf`**: Inline assembly audit of ARMv8 Performance Monitor Unit (PMU) registers with `SIGILL` trap recovery:
  * Hardware counters: `PMCR_EL0` (prescaler, counter enable), `PMCCNTR_EL0` (64-bit hardware cycle counter), `PMCNTENSET_EL0` (event enable), `PMCCFILTR_EL0` (filtering). EL0 access is determined via trap recovery on `PMCCNTR_EL0`.
  * Event catalog: `L1I_CACHE_REFILL` (0x0001), `L1D_CACHE_REFILL` (0x0003), `L1D_CACHE` (0x0004), `INST_RETIRED` (0x0008), `BR_MIS_PRED` (0x0010), `CPU_CYCLES` (0x0011), `L2D_CACHE` (0x0016), `L2D_CACHE_REFILL` (0x0017), `MEM_ACCESS` (0x0023).
* **`socprobe disasm <HEX...>`**: Standalone AArch64 machine-instruction disassembler with automatic SMC, PMU, and SMCCC / PSCI function annotations.

##### In-Memory Silicon Hardware Database (Qualcomm Reference Catalog)

* **`socprobe pmic`**:
  * Qualcomm SPMI Arbiter architecture: Configuration (`0x01C0A000`), Core (`0x01C40000`), Channel Windows (`0x01E00000`), and Observer Windows (`0x03E00000`).
  * Per-peripheral register specifications: REVID (0x0100), PON reset/power-on control (0x0800), BUA backup battery (0x1000), TSENS on-die temp alarm (0x2400), SMBB charger (0x3100), FG_BATT fuel gauge (0x4000), GPIOs (0xC000), and MPPs (0xD000).
  * 12 core PMIC Buck (SMPS) and LDO voltage regulator rails with step sizes, voltage ranges, and SPMI register addresses.
* **`socprobe volt` / `power`**:
  * PMIC DAC voltage translation equations: Core SMPS (`300mV + step * 5mV`), High-Range Bucks (`600mV + step * 10mV`), Low-Range LDOs (`375mV + step * 12.5mV`), High-Range LDOs (`1750mV + step * 12.5mV`).
  * Instantaneous power dissipation equations (`P = C * V^2 * f` and `P = V * I`).
  * Coulomb counter current sense and ADC equations (`1.49 uV / Rsense` and `152.58 uV ADC`).
  * Active silicon core power estimation profiles (Sleep, LITTLE Eco, BIG Burst, Adreno 3D GPU).
* **`socprobe mmio [filter]`**:
  * In-memory physical MMIO register map covering 56+ hardware silicon blocks: GCC, TLMM, SPMI, QFPROM, PSHOLD, TSENS, SDHC, UFSHC, UFS-ICE, GENI-I2C, DWC3 USB, Adreno GPU, MDSS/DPU, MIPI DSI, LPASS Audio, Crypto Engine, APCS, CPUFreq-HW, CSIPHY, CSID, IFE, BPS, IPE, aDSP, cDSP, mDSP, IPA, SNOC, CNOC, MMNOC, BIMC, CE5 Crypto, BAM DMA, HWKM, UFS ICE, CPR, TSENS ROSC, Soundwire, SLIMbus, and HTP NPU.
* **`socprobe clock` / `clocks` / `clk`**:
  * Qualcomm Global Clock Controller (GCC) & RPM clock tree architecture.
  * Root Clock Generator (RCGR) layout: `CMD_RCGR` (+0x0000: Root enable, frequency switch update, root off status), `CFG_RCGR` (+0x0004: clock source select XO/GPLL, divider ratio, bypass/MND mode), `M_RCGR`, `N_RCGR`, `D_RCGR` fractional multiplier polynomials.
  * Clock Branch Control (CBCR) layout: `CLK_ENABLE`, `CLK_OFF` hardware gate status.
  * Core clock branches: Storage (`GCC_SDCC1/2_APPS`), SuperSpeed USB (`GCC_USB30_MASTER`), Bus Wrappers (`GCC_QUPV3_WRAP_0_M/S_AHB`), Camera (`GCC_CAMSS_TOP_AHB`), Display (`GCC_DISP_AHB`), GPU (`GCC_GPU_CFG_AHB`), Crypto Core (`GCC_CRYPTO_CLK`), and CPU Dynamic PLL (`APCS_CPU_PLL_CLK`).
* **`socprobe rosc` / `ring` / `cpr`**:
  * Silicon Ring Oscillators (ROSC) & Silicon Aging / Transistor Degradation Monitors.
  * Core Power Reduction (CPR) Adaptive Voltage Scaling (AVS) controller (`0x090D8000` / `0x01668000`).
  * On-die ring oscillator banks: Inverter delay chains (High/Std/Low-VT thresholds), NAND2/NOR2 logic delay chains for silicon speed binning, Pass-gate delay lines (contact and routing resistance), and interconnect capacitive delay lines.
  * Hardware control registers: `CPR_CONFIG` (open/closed loop mode), `CPR_STEP_QUOT_MIN/MAX`, `CPR_RESULT_0` (measured error delta & PMIC step recommendation), and `CPR_ROSC_MASK`.
  * TSENS thermal-dependent ring oscillators calibrated against TCXO crystal.
* **`socprobe crypto` / `ce`**:
  * Qualcomm Crypto Core (CE v5) Hardware Accelerator (`0x00700000`), BAM Dedicated Crypto DMA (`0x00704000`), Hardware Key Manager (`0x00730000`), and UFS Inline Crypto Engine (`0x01D88000`).
  * Hardware cryptographic primitives: AES-128/192/256 (ECB, CBC, CTR, XTS, CCM, GCM), SHA-1, SHA-256, SHA-384, SHA-512, HMAC-SHA256, and 3DES.
  * Silicon registers: `CRYPTO_CONFIG`, `CRYPTO_ENGINES_AVAIL`, `CRYPTO_STATUS`, `CRYPTO_AUTH_SEG_CFG`, `CRYPTO_ENCR_SEG_CFG`, `CRYPTO_ENCR_KEY0..7` (TrustZone secured), `CRYPTO_AUTH_IV0..3`, and `ICE_REGS_CONTROL`.
* **`socprobe ai` / `npu` / `htp`**:
  * Hexagon Tensor Processor (HTP) & HMX Matrix Engines (`0x08380000`) within Hexagon cDSP compute subsystem (`0x08300000`).
  * Hardware compute engines: INT8, INT16, FP16, and BFLOAT16 GEMM Matrix dot-product; 1024-bit HVX SIMD vector registers (`V0`-`V31`, 128 parallel 8-bit MACs/cycle); on-die hardware ReLU, LeakyReLU, Sigmoid, and GELU activation interpolation.
  * Registers: `HTP_CORE_CFG` (clock gate, precision mode), `HTP_STATUS`, `HTP_DMA_SRC/DST_PTR` (64-bit tensor DMA addresses), `HTP_TENSOR_DIM_M_N_K` (GEMM dimensions), `HTP_ACCUM_CTRL`, and `HVX_VECTOR_CFG`.
  * Adreno GPU machine learning FP16 dot-product accelerators (`dot2acc` / `dot4acc`).
* **`socprobe ardp`**:
  * Hexagon Audio Routing DSP (ARDP) & Low-Power Audio Subsystem (LPASS `0x062D0000`).
  * Digital bus controllers: MIPI Soundwire v1.1 master (`0x06280000`) for digital microphones and smart amplifiers; SLIMbus serial interconnect (`0x062DC000`).
  * Audio Front-End (AFE) PCM routing crossbar, acoustic echo cancellation (AEC), noise suppression, and multi-channel circular DMA rings.
* **`socprobe smi`**:
  * System Management Interface & Shared Memory Interconnect.
  * Inter-Processor Communication (IPC): APCS IPC hardware doorbells (`0x090B5000`) triggering interrupts to aDSP, cDSP, mDSP, and RPM.
  * Shared Memory Point-to-Point (SMP2P `0x0163C000`) 32-bit cross-core lockless status signaling.
  * Physical Shared Memory (SMEM) 2 MB reserved DRAM carveout (`0x86000000` - `0x861FFFFF`).
* **`socprobe psci` / `tz`**:
  * ARM SMCCC (Secure Monitor Call Calling Convention) register protocol (`X0-X7` input, `X0-X3` return).
  * 14 standard PSCI function IDs: `PSCI_VERSION` (0x84000000), `CPU_SUSPEND` (0x84000001 / 0xC4000001), `CPU_OFF` (0x84000002), `CPU_ON` (0x84000003 / 0xC4000003), `AFFINITY_INFO` (0x84000004 / 0xC4000004), `SYSTEM_OFF` (0x84000008), `SYSTEM_RESET` (0x84000009), `SYSTEM_RESET2` (0x84000012 / 0xC4000012), and `MEM_PROTECT` (0x84000013).
  * Qualcomm QSEE/SCM SIP IDs: `TZ_SCM_CMD_SIP` (0x02000101), `TZ_QFPROM_READ_FUSE` (0x02000200), `TZ_QFPROM_WRITE_FUSE` (0x02000300), `TZ_PIL_PAS_AUTH_RESET` (0x02000400), `TZ_MEM_PROTECT_XPU` (0x02000800), and `TZ_SMMU_SECURE_CFG` (0x02000900).
* **`socprobe isp` / `camera`**:
  * Qualcomm Spectra Dual IFE, CSID/CSIPHY 4-lane MIPI receivers, ICP, BPS, and IPE processing pipeline.
  * In-memory Hardware Lookup Tables (LUTs):
    1. **3D-LUT Color Transform**: 17x17x17 tetrahedral mesh (4,913 RGB calibration nodes) for DCI-P3, sRGB, Rec.2020 HDR color space mapping.
    2. **Gamma Correction LUT**: 512 entries per color channel (R, G, B) x 14-bit depth for perceptual non-linear luminance mapping.
    3. **Lens Shading Correction (LSC)**: 17x13 spatial mesh compensating for optical vignetting and chromatic falloff.
    4. **Color Correction Matrix (CCM)**: 3x3 floating-point sensor cross-talk and white balance matrix.
    5. **Bad Pixel Correction (BPC) & Demosaic**: Raw Bayer pixel defect detection and interpolation registers.
* **`socprobe dsp`**:
  * Qualcomm Hexagon QDSP6 v66/v68 processors:
    * **aDSP (Audio DSP)**: Base `0x062D0000`, LPASS (Low-Power Audio Subsystem) for hardware MP3/AAC/FLAC decoding, voice processing, and Soundwire.
    * **cDSP (Compute / AI DSP)**: Base `0x08300000`, Hexagon QDSP6 v68 featuring **HVX** (1024-bit SIMD vector extensions) and **HMX** (INT8/FP16 Tensor NPU matrix accelerator) for on-device AI, NNAPI, and computer vision.
    * **mDSP (Modem Subsystem)**: Base `0x04080000`, 4G/5G Baseband Processor authenticated via TrustZone PIL PAS (SMC `0x02000400`).
  * **IPA (IP Accelerator) Network Offload Engine**:
    * Physical MMIO window `0x01E40000 - 0x01EBFFFF` (768 KB).
    * Hardware IPv4/IPv6 packet routing, NAT translation, header insertion/removal, and hardware firewall rules.
    * GSI (Generic Software Interface) DMA ring buffers for zero-copy CPU-to-modem packet handoff.
* **`socprobe adc` / `a2d`**:
  * Qualcomm PMIC VADC / ADC5 15-bit / 16-bit Sigma-Delta Analog-to-Digital Converter (SPMI 0x3100 / 0x3C00).
  * Analog input multiplexer channels: VBAT (1/3 prescaler), VPH_PWR (1/3 prescaler), VDD_MSM (1/1 prescaler), USB_IN (1/16 prescaler), DIE_TEMP (on-die junction), and XO/PMIC/PA/SYS thermistors.
  * Conversion and timing registers: `ADC_DIG_PARAM` (decimation ratio), `ADC_FAST_AVG` (sample averaging), `ADC_CH_SEL_CTL`, `ADC_EN_CTL`, `ADC_CONV_REQ`, and 16-bit result registers (`ADC_DATA_LOW` / `ADC_DATA_HIGH`).
* **`socprobe noc` / `traffic`**:
  * System Interconnect Fabrics: System NoC (SNOC), Config NoC (CNOC), Multimedia NoC (MMNOC), and BIMC LPDDR4x memory controller arbiter.
  * Traffic Quality of Service (QoS): Port priority levels (0 - 15), dynamic urgency forwarding for real-time display, and token-bucket bandwidth limiters.
  * Hardware Bandwidth Monitors (BWMON): Real-time Adreno GPU and CPU memory bus monitors with hardware sampling windows and throttling interrupts.

```bash
# Display silicon hardware telemetry overview with zero filesystem dependencies
busybox socprobe status

# Audit CPU architectural registers via inline assembly
busybox socprobe cpu

# Measure real-time core clock frequency via assembly timing loop
busybox socprobe pll

# View GCC/RPM clock tree, RCGR dividers & CBCR branch registers
busybox socprobe clock

# View SPMI PMIC voltage regulator specifications and registers
busybox socprobe pmic

# Inspect PMIC voltage step equations and power models
busybox socprobe volt

# View in-memory physical MMIO hardware memory map (56+ blocks)
busybox socprobe mmio

# Filter MMIO hardware blocks by name or subsystem
busybox socprobe mmio crypto

# Inspect ARM SMCCC PSCI and TrustZone SMC call registers and SIP IDs
busybox socprobe psci

# View Spectra ISP pipeline, CSID/CSIPHY, and 3D/Gamma/LSC hardware LUTs
busybox socprobe isp

# Probe Hexagon DSPs (aDSP, cDSP HVX/HMX AI NPU) and IPA network offloader
busybox socprobe dsp

# Inspect Audio Routing DSP (ARDP), Soundwire & SLIMbus registers
busybox socprobe ardp

# Inspect PMIC VADC / ADC5 analog-to-digital conversion channels and registers
busybox socprobe adc

# View System NoC interconnects, QoS arbiters, and BWMON bandwidth monitors
busybox socprobe noc

# Inspect System Management Interface (SMI) & shared memory mailboxes
busybox socprobe smi

# Probe Silicon Ring Oscillators (ROSC), Aging & CPR/TSENS sensors
busybox socprobe rosc

# Inspect Qualcomm Crypto Engine (CE v5), HWKM & Inline Crypto Engine (ICE)
busybox socprobe crypto

# View Hexagon Tensor Processor (HTP / HMX) & AI accelerators
busybox socprobe ai

# Audit ARMv8 PMU hardware performance counter registers via inline assembly
busybox socprobe pmu

# Disassemble raw AArch64 machine instructions (with automatic SMC & PMU annotations)
busybox socprobe disasm d5380000 d4000003 90000800 91000021 b9400000 d65f03c0
```

---

### 9. Process Tracing & Userspace Virtualization

#### `strace`
Zero-dependency multi-architecture system call and signal tracer (`x86_64`, `aarch64`, `arm`, `i386`) with `strace-7.1`-derived syscall tables and category filters.

* `-f`: Follow child processes and threads across `fork`, `vfork`, and `clone` (`[pid N]` prefixing).
* `-p PID`: Attach to a running process.
* `-s NUM`: Maximum string/byte-buffer length to print (default: `32`).
* `-v`: Verbose dump of full structs and arrays.
* `-e EXPR`: Filter syscalls by `trace=file,process,network,signal,desc,memory`, comma-separated syscall names, or `!` negation.
* `-o FILE`: Write trace output to `FILE` instead of `stderr`.
* **Rich Decoders**: `execve`/`execveat` `argv[]`, `read`/`write`/`pread64`/`pwrite64`/`sendto`/`recvfrom` byte dumps, `sockaddr` (`AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_NETLINK`), `socket`/`socketpair`, `fcntl`, `kill`/`tgkill`, `wait4`, `ppoll`, `statx`, and `clone`, plus transparent signal forwarding (e.g., `SIGILL` ARMv8 CPUID probes).

```bash
# Trace file and network syscalls across forked children
busybox strace -f -e trace=file,network /bin/sh -c 'ls /tmp'

# Trace execve arguments and write buffers
busybox strace -e execve,write /bin/echo hello
```

---

#### `fakeroot` & `faked`
Dual-mode fake root environment supporting both **100% static binaries** (via `ptrace`) and **classic dynamic `LD_PRELOAD`** (`faked` SysV IPC daemon, wire-compatible with GNU `fakeroot 1.37.2`).

* **Default `ptrace` Mode** (no `.so` required; works on static `busybox-arm64` and dynamic binaries):
  * Tracks per-process virtual `uid`/`euid`/`suid`/`fsuid` and `gid`/`egid`/`sgid`/`fsgid` across `fork`/`vfork`/`clone`.
  * Maintains an in-memory `(dev, ino)` virtual ownership/mode/device database for `chown`, `lchown`, `fchown`, `fchownat`, `chmod`, `fchmod`, `fchmodat`, `mknod`, `mknodat`, `unlink`, `unlinkat`, and `rmdir`, patching `stat`, `lstat`, `fstat`, `newfstatat`, and `statx` results.
* **Classic `LD_PRELOAD` + `faked` Mode**:
  * `fakeroot -l /path/to/libfakeroot.so [--faked PATH] ...`: Spawns `faked` over SysV IPC (`msgget`/`msgsnd`/`msgrcv`) and sets `FAKEROOTKEY` + `LD_PRELOAD`.
  * `faked [--debug] [--foreground] [--cleanup] [--key KEY] [--save-file FILE] [--load] [--unknown-is-real]`: Standalone SysV IPC daemon.
* `-s FILE` / `-i FILE`: Save/load virtual `(dev, ino)` ownership database in GNU `fakeroot` format.
* `-u`: Keep real `uid`/`gid` for unknown files instead of `0:0`.

```bash
# Static-safe ptrace fakeroot session with persistent state
busybox fakeroot -s /tmp/fake.db sh -c 'chown 1000:2000 out.bin && chmod 4755 out.bin'
busybox fakeroot -i /tmp/fake.db stat -c '%u:%g %a' out.bin
```

---

#### `faketime`
System clock virtualization across `clock_gettime`, `gettimeofday`, and `time` without root privileges.

* **Default `ptrace` Mode** (works on static and dynamic binaries): Strips `AT_SYSINFO_EHDR` from the tracee stack `auxv` on `PTRACE_EVENT_EXEC` so libc falls back from vDSO to syscalls, enabling interception of `CLOCK_REALTIME`, `CLOCK_REALTIME_COARSE`, `CLOCK_MONOTONIC`, `gettimeofday`, and `time` across multi-threaded/forked children.
* **`LD_PRELOAD` Mode (`-l LIB`)**: Sets `FAKETIME` and `LD_PRELOAD` for `libfaketime.so`.
* **Timestamp Formats**: Absolute (`'2008-12-24 08:15:42'`), ticking absolute (`'@2008-12-24 08:15:42'`), relative offsets (`'+365d'`, `'-2h'`, `'+30m'`, `'+1.5y'`), speed scaling (`'x10'`), `-f` / `--freeze`, `--exclude-monotonic`, and `-p PID`.

```bash
# Run command with frozen historical clock
busybox faketime -f '2015-05-01 12:00:00' date

# Run command 365 days in the future
busybox faketime '+365d' date
```

---

#### `proot`
Userspace `ptrace` `chroot`, bind-mount, and container execution engine requiring **no root privileges** (`CAP_SYS_CHROOT` / `CAP_SYS_ADMIN` not needed).

* `-r PATH` / `--rootfs=PATH`: Set guest root directory and translate all path-taking syscalls (`openat`, `newfstatat`, `statx`, `faccessat`, `readlinkat`, `mkdirat`, `unlinkat`, `renameat*`, `execve`, `execveat`, `chdir`, `getcwd`, etc.).
* `-b SRC[:DST]` / `--bind=SRC[:DST]`: Virtual bind mounts (longest guest-prefix match wins).
* `-w PATH` / `--pwd=PATH`: Set initial working directory inside guest.
* `-0` / `-i UID:GID`: Emulate root (`0:0`) or custom `UID:GID` in `get*id` calls.
* `-k VER`: Override `uname().release`.
* `-q CMD`: Execute foreign-architecture guest binaries under QEMU user-mode emulator.
* **Dynamic Container Support**: Resolves guest symlinks (`pr_resolve_guest_symlinks`) so absolute symlinks stay confined to the guest rootfs, translates `#!` shebangs, redirects ELF `PT_INTERP` through the guest dynamic linker (`ld.so --argv0 ...`), and provisions standard Linux `PATH` when entering a `-r` rootfs from Android.

```bash
# Run a dynamic Debian Bookworm container on Android without root
busybox proot -r /data/local/tmp/debian-bookworm -b /dev -b /proc -0 -w /root /bin/sh -c 'id; cat /etc/os-release'
```

---

### 10. Containers & Event Monitors

#### `nspawn`
Minimal native Linux namespace container runner using kernel `clone`/`unshare`, cgroup2 machine discovery, overlayfs ephemeral snapshots, `pivot_root` (with `chroot` fallback), and PTY proxy.

* `-D PATH`: Container rootfs directory; `-b` boots `systemd`/init; `-a` runs PID 1 reaper + payload.
* `-x` / `-r` / `-U` / `--private-network`: Ephemeral overlayfs (`-x`), read-only root (`-r`), userns UID/GID mapping (`-U`), isolated network.
* `-M NAME` / `--enter=NAME` / `--list`: Register machine state, enter running container namespaces by name, or list running containers.
* `-u USER` / `-C DIR` / `-E VAR[=VAL]` / `--bind[-ro]=SRC[:DST]` / `--tmpfs=DST` / `-P` / `-q`.

```bash
# Boot container or enter a running container by machine name
busybox nspawn -D /data/local/tmp/debian-bookworm -M debian -b
busybox nspawn --enter debian /bin/bash
```

---

#### `nsenter` (Container-Enhanced)
Standard namespace enter utility extended with dynamic cgroup2 container targeting, clean environment loading, and host↔container file operations.

* `-t PID` or `-M NAME` (`auto` supported) or `-C NAME` (shortcut for `-M NAME -a -r -w --clean-env`): Target PID or running container by machine name.
* `-l`: List running containers.
* `--clean-env`: Reset host environment and load container `PATH`/`HOME`/`SHELL`.
* `--push SRC DST` / `--pull SRC [DST]` / `--rm PATH...` / `--mv SRC DST`: Transfer or manage files inside a running container.

```bash
# Enter running container with clean environment or copy files in/out
busybox nsenter -C debian /bin/bash
busybox nsenter -M debian --push ./app /tmp/app
```

---

#### `fanotifyd` (alias: `fanotify`)
Kernel `fanotify` daemon monitoring mounts (`-m`), filesystems (`-f`), or directories (`-c`/`-d`) and reporting events with originating `PID`.

* `-p`: Auto-respond `FAN_ALLOW` to permission events; `-u`: request unlimited queue/marks; `-n COUNT`: exit after `COUNT` events.
* Supports mask letters `a` (access), `m` (modify), `w` (close-write), `0` (close-nowrite), `o` (open), `x` (open-exec), `c`, `d`, `A`, `O`, `X`.

```bash
busybox fanotifyd -m - - /data:mw
```

---

#### `fswatch`
Plug-and-play recursive `inotify` directory watcher with configurable debounce coalescing (`-d MS`, default `500`).

* `-w DIR` (repeatable), `-r` (recursive including new subdirs), `-b` (`MS_BIND` self-isolation).
* `-H PROC`: Send `SIGHUP` directly via `/proc` on settled change.
* `-u URL`: Native HTTP/HTTPS GET trigger (`{path}`, `{file}`, `{dir}`, `{event}`).
* `-j` / `-1` / `-n COUNT`: JSON-lines output and `FSWATCH_*` hook execution.

```bash
busybox fswatch -r -d 300 -H nginx /etc/nginx
```

---

#### `netlink` (alias: `procevents`)
Generic kernel netlink socket monitor listening on `uevent`, `proc` (`NETLINK_CONNECTOR CN_IDX_PROC`), `route`, `audit`, `netfilter`, `generic`, `selinux`, `sock_diag`, `xfrm`, `connector`, `nflog`, `iscsi`, or `crypto`.

* `-p PROTO`: Protocol name or number (default: `uevent`; `procevents` defaults to `proc`).
* `-g GROUPS` / `-G GRP,...`: Multicast group bitmask or comma-separated group IDs (`>31` supported).
* `-x` / `-b KB` / `-n COUNT`: Hex-dump binary payloads, set socket receive buffer, or exit after `COUNT` messages.

```bash
# Monitor kernel process fork/exec/exit events or rtnetlink messages
busybox procevents -n 20
busybox netlink -p route -G 1,5
```

---

## Build Targets

The root `Makefile` delegates custom build targets directly to [`Makefile.custom`](Makefile.custom), resolving cross-compilation toolchains and sysroots automatically:

```bash
# Android AArch64 (musl static, zero dynamic linker dependencies) -> bin/busybox-arm64
make arm64

# Host PC (x86_64 native) -> bin/busybox-x86_64
make host

# Container AArch64 (GNU glibc dynamic) -> bin/busybox-arm64-glibc
make glibc

# Build all target binaries in one pass
make all-bins
```

---

## License & Attribution

BusyBox is licensed under the **GNU General Public License, version 2** (GPLv2). See [LICENSE](LICENSE) for the complete license text.

Upstream BusyBox: [https://git.busybox.net/busybox](https://git.busybox.net/busybox)
