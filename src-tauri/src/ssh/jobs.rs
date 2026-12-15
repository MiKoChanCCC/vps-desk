use crate::models::ServerInfo;
use crate::ssh::session::SshSession;
use std::time::Duration;

pub async fn watch_job<F>(
    session: &SshSession,
    job_id: &str,
    mut on_line: F,
) -> Result<ServerInfo, String>
where
    F: FnMut(String),
{
    let mut offset = 0u64;
    loop {
        let poll = session.poll_job(job_id, offset).await?;
        offset = poll.next_offset;
        for line in poll.lines {
            on_line(line);
        }
        if poll.done {
            if !poll.ok {
                return Err(poll.error.unwrap_or_else(|| "远端部署任务执行失败。".into()));
            }
            return session.inspect().await;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
}
