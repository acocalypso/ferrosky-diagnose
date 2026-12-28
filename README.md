# Ferrosky Diagnose

Reads a diagnostics bundle of [Ferrosky](https://github.com/acocalypso/ferrosky) and shows what went wrong and when. It is a
separate program for the people who look into problems; Ferrosky does not need it.

- **Findings:** crashes, ends without a shutdown, lost devices, failed jobs and sequence steps, pictures that were not saved,
  refused requests, warnings of the program log, failed updates, little memory or space, heat, and times when the computer
  stood still. The serious ones come first, equal ones are counted, and one click leads to the line in the timeline.
- **Timeline:** the activity log and the program log in one list, with a search and a view of a single action from its start to
  its end. The times are those of the place where Ferrosky ran.
- **System:** version, computer, devices with their drivers, and the sessions.
- **Files:** every text file of the bundle, with a line filter.

The interface is in German or English, as the system says. A bundle stays on this computer: the program reads it into memory,
unpacks nothing to the disk and has no network connection.

## Use

Start the program and drop the zip file into the window, or give it on the command line:

```sh
ferrosky-diagnose bundle.zip                    # open the window with it
ferrosky-diagnose --text bundle.zip > report.md # the report as Markdown, without a window
```

**Copy report** puts the same Markdown on the clipboard.

A tester makes a bundle in the desktop app with **Help > Create diagnostics bundle**, in the browser with
**System > Report a problem**, or on the computer itself with `ferrosky diagnostics`. Bundles from Ferrosky 0.2.42 on have the
activity log. Older ones open too, but show only the program log.

## Build

```sh
cargo build --release     # target/release/ferrosky-diagnose
cargo test
SHOTS=<folder> cargo test pictures   # draw every page
```

`rust-toolchain.toml` pins the toolchain. Linux needs `pkg-config` and the packages for `wayland`, `x11` and `xkbcommon`.

Licence: [MPL-2.0](LICENSE)
