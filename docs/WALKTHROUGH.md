# Your first investigation (about 10 minutes)

This walkthrough follows one harmless file from upload to report. Everything in it is made up. The browser test in `scripts/verify_workflow.py` follows the same path.

**Words used here.** A *CTF* (Capture The Flag) is a security puzzle competition. Solving a puzzle reveals a secret text called a *flag*, for example `CTF{example}`. An *artifact* is a file you investigate. A *finding* is a conclusion you write down.

## Before you start

Follow the [installation steps](../README.md#installation), then run:

```bash
./ctfforge --auth
```

Open <http://127.0.0.1:8080> and sign in as `admin` with the password you chose.

Create the practice file in another terminal:

```bash
printf 'Synthetic service log.\nstatus=ok\ntoken=CTF{practice_flag_only}\nend of log\n' > /tmp/evidence.txt
```

## Steps

1. **Create a challenge.** Open **Challenges**, choose **New Challenge**, enter a title and save.
2. **Upload the file.** Choose **Upload** on the left and pick `/tmp/evidence.txt`. Analysis starts by itself.
3. **Read the analysis.** Open the **Analysis** tab. The SHA-256 value is the file's fingerprint. It should match the output of `sha256sum /tmp/evidence.txt`.
4. **Confirm the flag.** Open **Overview & Flags**. CTFForge found the flag and shows it as `CTF{***REDACTED***}`. Choose **Confirm**. The challenge becomes *solved*.
5. **Run a tool.** Open **Jobs & Tools**, keep `file (libmagic)` and choose **Run on evidence.txt**. The result says `ASCII text`. If a tool cannot run, the page says why.
6. **Record a finding.** Open **Findings & Notes**. Enter a title such as `Token found on line 3`, choose `evidence.txt` under **Linked artifact** and select **Record Finding**.
7. **See the connection.** Open **Investigation Graph** and select your finding. The line from `evidence.txt` to the finding lights up.
8. **Export the report.** Open **Reports** in the menu, choose **Generate Solved Export**, then **Download .md**. Open the file and search for `practice_flag_only`. It should not be there, because flags are hidden unless you opt in.

The report lists files and findings in separate sections. It does not yet show which file a finding is linked to. Use the graph for that.

## Stop and clean up

Press `Ctrl+C` in the terminal that runs CTFForge. Before that, you can set the practice challenge to `archived` with the status menu at the top right. Delete the practice file with `rm /tmp/evidence.txt`.
