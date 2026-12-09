# Reverse-engineering what you extracted

`pmscan extract` gives you the code a process is **actually running**, rebuilt from its memory
([extract.md](extract.md)). This page shows how to turn that code back into readable source with
[REA (Reverse Engineer Anything)](https://github.com/morluto/rea) and Claude Code. REA is a free
tool set that lets Claude open a program, decompile it (turn machine code back into code a
person can read), and follow its calls. It runs on your own machine.

There are three steps:

1. [Download REA](#step-1-download-rea)
2. [Ask Claude to set up REA](#step-2-ask-claude-to-set-up-rea)
3. [Ask Claude to reverse engineer an extracted file](#step-3-ask-claude-to-reverse-engineer-an-extracted-file)

Then: [an example with `sleep`](#example-sleep), [tips](#tips), and
[safety and legal notes](#safety-and-legal-notes).

## Step 1: download REA

You need [Claude Code](https://code.claude.com), `git` and an internet connection. Get REA from
its GitHub page:
```sh
cd ~/projects
git clone https://github.com/morluto/rea.git
```
Download REA only from `github.com/morluto/rea`. Look-alike copies exist.

## Step 2: ask Claude to set up REA

Start Claude Code in the REA folder:
```sh
cd ~/projects/rea
claude
```
Then ask:

> Set up REA from this folder for Claude Code, following REA's own install guide. I want to
> decompile Linux x86-64 ELF programs with Ghidra. Install what is missing (Node.js, a JDK,
> Ghidra) under my home directory, without sudo. Register REA's MCP server and its
> `reverse-engineer-anything` skill for all my projects. Then check that REA can start Ghidra.

Claude reads REA's guide, installs the parts that are missing, and asks before it changes your
setup. When it is done:
- `~/.claude.json` has an MCP server named `rea`, which runs REA with Node.js. Its settings name
  the Ghidra folder (`GHIDRA_INSTALL_DIR`) and the JDK folder (`JAVA_HOME`).
- The skill is in `~/.claude/skills/reverse-engineer-anything`.

Restart Claude Code. Type `/mcp` in Claude: `rea` should be listed as connected. You do this step
only once. It works for every folder you open in Claude Code later.

## Step 3: ask Claude to reverse engineer an extracted file

**Pick the file.** `extract` writes several files. Give Claude the `.elf` one:

| File | What it is |
|---|---|
| **`<name>.elf`** | **the one to reverse engineer.** The memory image, with headers that tools can read cleanly |
| `<name>.mem` | the evidence: byte for byte what was in memory. Keep it, but analyse the `.elf` |
| `<name>.run` | a copy you can run. Do not run it, unless it is in a VM or sandbox |
| `objects/<lib>.mem` | a loaded library (with `--libs`, `--object` or `--flagged`) |
| `anon/<start>-<end>.bin` | memory with code but no file behind it (with `--flagged`). Raw bytes; `<start>` is its address in hex |
| `manifest.txt`, `<name>.map`, `libs.txt` | facts that help Claude: the load bias, the missing ranges, and the findings |

**Copy it to a work folder.** Treat the image as untrusted data. Put it in a folder of its own,
together with the three text files, and start Claude there:
```sh
mkdir -p ../re-work/sleep.10611
cp pmscan_output/sleep.10611/{sleep.elf,sleep.map,libs.txt,manifest.txt} ../re-work/sleep.10611/
cd ../re-work/sleep.10611
claude
```

**Ask.** Say which file, what pmscan found, and where to write the source. For example:

> Use REA to reverse engineer `sleep.elf` back to source code. It is a memory image extracted by
> pmscan from `/usr/lib/cargo/bin/coreutils/sleep`. `manifest.txt` has the load bias, `sleep.map`
> lists the missing ranges (zero-filled: ignore code there), and `libs.txt` has pmscan's findings.
> Find `main` and the code of the program, decompile it, rename the functions by what they do,
> and write readable source to `./reconstructed/`. Add a comment to each function with its
> address. Write a `README.md` there that says what is certain and what is a guess. Do not run
> the program.

You can also start your request with `/reverse-engineer-anything`. That loads REA's skill first.

More requests you can make:

> `libs.txt` reports an M1 finding: a changed code page. Find that function in `sleep.elf`,
> decompile it, and compare it with the same function in the original program file (its path is
> the `exe` row of `manifest.txt`). Explain what the change does.

> `anon/7f3a40000000-7f3a40010000.bin` is code found in memory with no file behind it. Open it as
> raw x86-64 code at base `0x7f3a40000000` and explain what it does.

## Example: sleep

This is a real run, with the files of `pmscan_output/sleep.10611` and the first request of
[Step 3](#step-3-ask-claude-to-reverse-engineer-an-extracted-file). The program is the `sleep`
of uutils coreutils 0.10.0: one stripped Rust program of 11.8 MB that holds 109 commands.

It took about 11 minutes. Most of the time went into the first look at the program: REA had
Ghidra import and analyse it, which took about 3 minutes. Every later step took seconds. Claude
wrote these files:

| File | What it holds |
|---|---|
| `reconstructed/sleep.rs` | the `sleep` command, rebuilt as Rust: its argument parser, `sleep()`, and notes on the library calls |
| `reconstructed/coreutils_main.rs` | `main`: how the program picks the `sleep` command from its own name |
| `reconstructed/README.md` | what was recovered, an address table, and which parts are certain or a guess |
| `reconstructed/OPERATIONS.md` | every REA step Claude took, in order, with times and errors |

Here is the heart of it, `sleep()`, as Claude rebuilt it. Each operand is parsed and added up,
then the program sleeps once:
```rust
fn sleep(args: &[&str]) -> UResult<()> {
    let mut arg_error = false;

    let sleep_dur = args
        .iter()
        .filter_map(|input| match parse_time::from_str(input, true) {
            Ok(duration) => Some(duration),
            Err(error) => {
                arg_error = true;
                show_error!("{error}");
                None
            }
        })
        .fold(Duration::ZERO, |acc, n| acc.saturating_add(n));

    if arg_error {
        return Err(UUsageError::new(1, ""));
    }
    thread::sleep(sleep_dur);
    Ok(())
}
```
Rebuilt source is a good guess, not the original. Check it against the real program. The source
says a bad operand prints an error, then a "Try ... --help" line, and exits with code 1. The real
`sleep` does that:
```
$ sleep 1x; echo "exit code $?"
sleep: invalid time interval '1x'
Try 'sleep --help' for more information.
exit code 1
```

## Tips

- **Give Claude `manifest.txt`.** pmscan reports *run-time* addresses: where the code was in the
  process. REA shows Ghidra's addresses. For a normal Linux program (`DYN`), Ghidra address =
  run-time address − load bias + `0x100000`. The load bias is in `manifest.txt`, so Claude can do
  this for you. Ask for all three addresses in the comments.
- **Give Claude `<name>.map`.** Pages that were not in memory are zeros in the image. Code there
  means nothing. When `from RAM` in the summary is 100%, nothing is missing.
- **Large programs take longer.** The first REA step on a big program can take several minutes.
  Ask for the part you care about (one command, one function, one finding), not the whole
  program.
- **Names are lost when REA closes the program.** Keep what you need in files: ask Claude to write
  the source and notes into the work folder, as above.
- **Check the result.** Compile the rebuilt source if you can, and compare what it does with the
  real program or with the `.run` copy (in a VM or sandbox).

## Safety and legal notes

- **The image is untrusted data.** Analyse it in a folder of its own. When the checks found
  something, or `extract` printed `run  !` (the copy differs from the file on disk), run `.run`
  only in a VM or sandbox. It contains the code that ran, changes included.
- **The image can hold secrets.** Process memory may contain keys, passwords and personal data.
  pmscan writes the files with mode 0600. Think before you share them or upload them to an online
  service.
- **Analyse only software you are allowed to examine**: your own, software you have permission to
  analyse, or what the law allows for research, interoperability and security analysis.
