//! Runs the command-line tools, none of them for longer than it may take.

use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::time::timeout;
use tracing::warn;

/// How long one `ip`, `conntrack` or `nft` may take; normally it is milliseconds.
/// Changes wait for each other, and the app loads the kill-switch only after its
/// route change, so one that hangs would leave later VPNs without it.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(5);

/// Run `cmd` to its end with `input` on its standard input. After `limit` it is
/// killed, and the error is an [`tokio::time::error::Elapsed`]; what it was asked to
/// do may have happened all the same.
pub async fn run(mut cmd: Command, what: &str, input: &str, limit: Duration) -> Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("spawn {what}"))?;
    match timeout(limit, finish(&mut child, input)).await {
        Ok(output) => output.with_context(|| format!("run {what}")),
        Err(elapsed) => {
            // Wait until it is gone. A request that is already in the kernel can't be
            // called off, and must not take effect after the next change.
            match timeout(limit, child.kill()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!("{what} may still be running: {e}"),
                Err(_) => warn!("{what} was killed but doesn't end"),
            }
            Err(elapsed).with_context(|| format!("{what} did not finish in time"))
        }
    }
}

async fn finish(child: &mut Child, input: &str) -> std::io::Result<Output> {
    let mut written = Ok(());
    // Closed at the end of the block, which is what tells the tool to start.
    if let Some(mut stdin) = child.stdin.take()
        && !input.is_empty()
    {
        written = stdin.write_all(input.as_bytes()).await;
    }
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let (status, stdout, stderr) = tokio::join!(child.wait(), read(stdout), read(stderr));
    let status = status?;
    // A tool that failed before it read its input says why itself.
    if status.success() {
        written?;
    }
    Ok(Output {
        status,
        stdout: stdout?,
        stderr: stderr?,
    })
}

async fn read(from: Option<impl AsyncRead + Unpin>) -> std::io::Result<Vec<u8>> {
    let mut all = Vec::new();
    if let Some(mut from) = from {
        from.read_to_end(&mut all).await?;
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::error::Elapsed;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[tokio::test]
    async fn output_and_input_get_through() {
        let cmd = sh("cat; echo oops >&2; exit 3");
        let out = run(cmd, "sh", "a script\n", TOOL_TIMEOUT).await.unwrap();
        assert_eq!(out.stdout, b"a script\n");
        assert_eq!(out.stderr, b"oops\n");
        assert_eq!(
            out.status.code(),
            Some(3),
            "a failure exit is no error here"
        );
        // Without input the tool isn't left waiting for it.
        let out = run(sh("cat"), "sh", "", TOOL_TIMEOUT).await.unwrap();
        assert!(out.status.success());
    }

    #[tokio::test]
    async fn a_tool_that_fails_before_reading_says_why() {
        // More than a pipe holds, so that writing it fails for certain.
        let script = "x".repeat(1 << 20);
        let cmd = sh("echo broken >&2; exit 1");
        let out = run(cmd, "sh", &script, TOOL_TIMEOUT).await.unwrap();
        assert_eq!(out.stderr, b"broken\n");
        assert!(
            run(sh("exit 0"), "sh", &script, TOOL_TIMEOUT)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_tool_that_hangs_is_gone_when_the_call_returns() {
        let pid_file = std::env::temp_dir().join(format!("helper-tool-{}", std::process::id()));
        let cmd = sh(&format!("echo $$ > {}; exec sleep 30", pid_file.display()));
        // Long enough for `sh` to write its number, also on a busy machine.
        let err = run(cmd, "sleep", "", Duration::from_secs(2)).await;
        // Callers that wrap it still have to recognise it.
        assert!(err.unwrap_err().context("outer").is::<Elapsed>());
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        std::fs::remove_file(&pid_file).unwrap();
        assert!(!std::path::Path::new("/proc").join(pid.trim()).exists());
    }

    #[tokio::test]
    async fn a_missing_tool_is_not_a_timeout() {
        let missing = Command::new("/nonexistent/tool");
        let err = run(missing, "tool", "", TOOL_TIMEOUT).await.unwrap_err();
        assert!(!err.is::<Elapsed>());
    }
}
