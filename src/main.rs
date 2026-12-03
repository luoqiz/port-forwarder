//! port-forwarder
//!
//! 把本机某个端口上收到的所有 TCP 连接，原封不动（字节级）转发到另一台主机的指定端口。
//! 不做协议解析，因此 HTTP / WebSocket / Redis / MySQL / 自定义协议都能直通。
//!
//! 配置优先级：命令行参数 > 配置文件 > 内置默认值。
//! 配置文件放在可执行文件所在目录，首次启动时自动生成。

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Local;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal;
use tokio::sync::Semaphore;

mod port_owner;

/// 单次读写缓冲区大小
const BUF_SIZE: usize = 16 * 1024;

/// 按顺序查找的配置文件候选名（位于可执行文件所在目录）
const CONFIG_CANDIDATES: [&str; 3] = [CONFIG_FILE_NAME, "port-forwarder.toml", "config.toml"];

/// 首选的配置文件名
const CONFIG_FILE_NAME: &str = "forwarder.toml";

/// 连接目标主机的超时。系统默认要等 21 秒，客户端会被吊住。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// 默认最大并发连接数
const DEFAULT_MAX_CONNS: usize = 1024;

/// 非 verbose 模式下，每转发这么多字节打一条进度日志
const LOG_EVERY_BYTES: u64 = 1024 * 1024;

/// 打印一条带时间戳的日志
macro_rules! log {
    ($($arg:tt)*) => {{
        println!("[{}] {}", Local::now().format("%Y-%m-%d %H:%M:%S%.3f"), format_args!($($arg)*));
    }};
}

#[derive(Debug)]
struct Config {
    /// 本机监听地址，例如 0.0.0.0:9000
    listen: String,
    /// 目标地址，例如 192.168.1.100:80
    target: String,
    /// 配置来源描述，仅用于日志
    origin: String,
    /// 最大并发连接数
    max_conns: usize,
    /// 空闲超时：两个方向都无数据超过该时长就断开。None 表示不限制。
    idle_timeout: Option<Duration>,
    /// 是否逐块打印转发日志
    verbose: bool,
    /// 是否关闭进度日志（连接级日志仍然保留）
    quiet: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let code = run().await;
    pause_before_exit();
    code
}

async fn run() -> ExitCode {
    // ---- 加载配置 ----
    let cfg = match load_config() {
        Ok(LoadOutcome::Ready(cfg)) => cfg,
        Ok(LoadOutcome::Help) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Ok(LoadOutcome::Generated) => {
            // 生成配置是正常流程，不是失败
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            print_fail(&msg);
            print_usage_hint();
            return ExitCode::FAILURE;
        }
    };
    log!("配置来源: {}", cfg.origin);

    // ---- 绑定监听端口 ----
    let listener = match TcpListener::bind(&cfg.listen).await {
        Ok(l) => l,
        Err(e) => {
            print_fail(&bind_error_message(&cfg.listen, &e));
            return ExitCode::FAILURE;
        }
    };

    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| cfg.listen.clone());

    print_ok(&local, &cfg.target, &cfg.origin, &cfg);
    log!("等待连接…（按 Ctrl+C 停止）");

    let cfg = Arc::new(cfg);
    let conn_seq = AtomicU64::new(0);
    // 用信号量限制并发连接数，避免被扫描时无限 spawn。
    // 同时它本身就是活跃连接计数器，不必再单独维护一个计数。
    let permits = Arc::new(Semaphore::new(cfg.max_conns));

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (client, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        log!("接受连接出错: {}", e);
                        continue;
                    }
                };

                // 拿不到许可说明已达并发上限，直接拒绝
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        log!("已达并发上限 {}，拒绝来自 {} 的连接", cfg.max_conns, peer);
                        drop(client);
                        continue;
                    }
                };

                let id = conn_seq.fetch_add(1, Ordering::Relaxed) + 1;
                let cfg = cfg.clone();

                tokio::spawn(async move {
                    handle_conn(id, client, peer, &cfg).await;
                    // 任务结束（含 panic 展开）时释放许可
                    drop(permit);
                });
            }
            _ = signal::ctrl_c() => {
                // 已用掉的许可数就是当前活跃连接数
                let busy = cfg.max_conns.saturating_sub(permits.available_permits());
                log!("收到 Ctrl+C，停止接受新连接。");
                if busy > 0 {
                    log!("正在中断 {busy} 条未结束的连接。");
                }
                print_ok_stop();
                return ExitCode::SUCCESS;
            }
        }
    }
}

/// 处理一条连接：连接目标、双向搬运、结束时打印汇总
async fn handle_conn(id: u64, client: TcpStream, peer: std::net::SocketAddr, cfg: &Config) {
    let started = Instant::now();
    log!("[#{id}] 新连接来自 {}，正在连接目标 {} …", peer, cfg.target);

    let _ = client.set_nodelay(true);

    // 系统默认要等 21 秒才失败，这里给个上限，避免客户端被长时间吊住
    let upstream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect(&cfg.target),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log!(
                "[#{id}] 连接目标 {} 失败: {}，关闭该连接",
                cfg.target, e
            );
            return;
        }
        Err(_) => {
            log!(
                "[#{id}] 连接目标 {} 超时（超过 {} 秒），关闭该连接",
                cfg.target,
                CONNECT_TIMEOUT.as_secs()
            );
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    match upstream.peer_addr() {
        Ok(addr) => log!("[#{id}] 目标已连通（{}），开始转发", addr),
        Err(_) => log!("[#{id}] 目标已连通，开始转发"),
    }

    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();

    // 两个方向共享同一个活动时钟，空闲超时按「双向都没动静」计算。
    // 否则像 SSE / 服务端推送这种只收不发的连接会被误杀。
    let activity = Arc::new(AtomicU64::new(0));

    let opts = CopyOpts {
        id,
        verbose: cfg.verbose,
        quiet: cfg.quiet,
        idle_timeout: cfg.idle_timeout,
        started,
        activity,
    };

    // 上行：客户端 -> 目标；下行：目标 -> 客户端
    let up = tokio::spawn(copy_loop(opts.clone(), "上行", cr, uw));
    let down = tokio::spawn(copy_loop(opts, "下行", ur, cw));

    let (up_bytes, down_bytes) = match (up.await, down.await) {
        (Ok(a), Ok(b)) => (a, b),
        _ => (0, 0),
    };

    let cost = started.elapsed();
    log!(
        "[#{id}] 连接结束：上行 {} / 下行 {}，耗时 {:.3}s",
        format_size(up_bytes),
        format_size(down_bytes),
        cost.as_secs_f64()
    );
}

/// 单向搬运的运行时选项
#[derive(Clone)]
struct CopyOpts {
    id: u64,
    verbose: bool,
    quiet: bool,
    idle_timeout: Option<Duration>,
    /// 连接建立的时刻，作为活动时钟的基准
    started: Instant,
    /// 最近一次双向活动时刻（相对 started 的毫秒数），两个方向共享
    activity: Arc<AtomicU64>,
}

impl CopyOpts {
    /// 记录本方向刚刚有数据流动
    fn touch(&self) {
        let ms = self.started.elapsed().as_millis() as u64;
        self.activity.store(ms, Ordering::Relaxed);
    }

    /// 距最近一次任意方向活动过了多久
    fn idle_for(&self) -> Duration {
        let now = self.started.elapsed().as_millis() as u64;
        let last = self.activity.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// 一次读取的结果
enum ReadOutcome {
    /// 读到 n 字节
    Data(usize),
    /// 对端正常关闭
    Eof,
    /// 双向空闲超时
    Idle,
    /// 真实读取错误
    Failed(std::io::Error),
}

/// 单向循环搬运：读一块、写一块，按需打日志
async fn copy_loop<R, W>(opts: CopyOpts, dir: &str, mut reader: R, mut writer: W) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let CopyOpts {
        id,
        verbose,
        quiet,
        idle_timeout,
        ..
    } = &opts;

    let mut buf = vec![0u8; BUF_SIZE];
    let mut total: u64 = 0;
    // 距上次打进度日志已转发的字节数（非 verbose 模式下用于节流）
    let mut since_log: u64 = 0;

    loop {
        let outcome = match *idle_timeout {
            Some(idle) => read_with_idle(&mut reader, &mut buf, idle, &opts).await,
            None => match reader.read(&mut buf).await {
                Ok(0) => ReadOutcome::Eof,
                Ok(n) => ReadOutcome::Data(n),
                Err(e) => ReadOutcome::Failed(e),
            },
        };

        let n = match outcome {
            ReadOutcome::Data(n) => {
                // 读到数据就算「有活动」，即使后续写入很慢，
                // 也不该让另一个方向误判成整条连接空闲。
                opts.touch();
                n
            }
            ReadOutcome::Eof => {
                log!("[#{id}] {dir} 对端已关闭");
                break;
            }
            ReadOutcome::Idle => {
                log!(
                    "[#{id}] {dir} 双向空闲超过 {} 秒，主动断开",
                    idle_timeout.map(|d| d.as_secs()).unwrap_or(0)
                );
                break;
            }
            ReadOutcome::Failed(e) => {
                log!("[#{id}] {dir} 读取失败: {e}");
                break;
            }
        };

        // 写入也加超时：对端不读会让发送缓冲塞满，write_all 会一直阻塞
        let write_result = match *idle_timeout {
            Some(idle) => tokio::time::timeout(idle, writer.write_all(&buf[..n]))
                .await
                .unwrap_or_else(|_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "对端长时间不接收数据",
                    ))
                }),
            None => writer.write_all(&buf[..n]).await,
        };

        match write_result {
            Ok(()) => {
                total += n as u64;
                since_log += n as u64;
                opts.touch();
                if *verbose {
                    log!("[#{id}] {dir} 转发 {n} 字节（累计 {}）", format_size(total));
                } else if !*quiet && since_log >= LOG_EVERY_BYTES {
                    // 默认模式：每累计 1MB 打一条，兼顾可观测性与性能
                    log!(
                        "[#{id}] {dir} 已转发 {}（累计 {}）",
                        format_size(since_log),
                        format_size(total)
                    );
                    since_log = 0;
                }
            }
            Err(e) => {
                log!("[#{id}] {dir} 写入失败: {e}");
                break;
            }
        }
    }

    // 半关闭：把 FIN 传给另一端，避免对方一直等待
    if let Err(e) = writer.shutdown().await {
        log!("[#{id}] {dir} 关闭写入端失败: {e}");
    }

    total
}

/// 带双向空闲判定的读取。
/// 每次等待到点后重新查看共享时钟：只要另一个方向期间有数据流动，就继续等，
/// 避免把「只收不发」的长连接（SSE、服务端推送）误判成空闲。
async fn read_with_idle<R>(
    reader: &mut R,
    buf: &mut [u8],
    idle: Duration,
    opts: &CopyOpts,
) -> ReadOutcome
where
    R: AsyncRead + Unpin,
{
    loop {
        let idle_for = opts.idle_for();
        if idle_for >= idle {
            return ReadOutcome::Idle;
        }

        match tokio::time::timeout(idle - idle_for, reader.read(buf)).await {
            Ok(Ok(0)) => return ReadOutcome::Eof,
            Ok(Ok(n)) => return ReadOutcome::Data(n),
            Ok(Err(e)) => return ReadOutcome::Failed(e),
            // 这一轮等待到期，回顶部按最新活动时间重新判定
            Err(_) => continue,
        }
    }
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b < KB {
        format!("{bytes} B")
    } else if b < KB * KB {
        format!("{:.1} KB", b / KB)
    } else if b < KB * KB * KB {
        format!("{:.2} MB", b / (KB * KB))
    } else {
        format!("{:.2} GB", b / (KB * KB * KB))
    }
}

// ============================ 配置加载 ============================

/// 首次启动时自动生成的配置文件内容。
/// 每一行都带中文注释，用户照着改就行。
fn config_template(listen: &str, target: &str) -> String {
    format!(
        r#"# ============================================================
# 端口转发配置
# ------------------------------------------------------------
# 本文件由程序首次启动时自动生成，修改后重启程序即可生效。
#
# 优先级：命令行参数 > 本文件 > 内置默认值。
#   带参数启动时，参数会覆盖这里对应的项（未传的那项仍生效）。
#   例：本文件写 target = "a:80"，启动时传 --target b:90，
#       实际生效的是 b:90。
#
# 提示：以 # 开头的是注释，可以随便写、随便删。
# ============================================================

# 【本机监听地址】客户端要连的那一头。
#   格式：地址:端口
#   0.0.0.0 表示监听所有网卡，局域网其它机器也能连进来。
#   只想本机访问就写 127.0.0.1。
#   只写端口号（如 9000）会自动补成 0.0.0.0:9000。
listen = "{listen}"

# 【转发目标】把请求转给哪台机器的哪个端口。
#   格式：主机IP或域名:端口
#   例：192.168.1.100:80、nas.local:3306、example.com:443
target = "{target}"

# ------------------------------------------------------------
# 以下是可选设置，删掉或保持注释状态都行，删掉就用默认值
# ------------------------------------------------------------

# 【最大并发连接数】默认 1024。
#   同时进行的连接超过这个数，新的连接会被直接拒绝。
#   防止端口被扫描时把进程压垮。
#max_conns = 1024

# 【空闲超时（秒）】默认不限制。
#   两个方向都没有任何数据流动、持续这么长时间后，才会自动断开。
#   只要有一个方向在传数据（比如服务端单向推送），就不算空闲。
#   设成 300 可以清理掉那些对方已经消失、但没发出关闭信号的死连接。
#   注意：WebSocket / 数据库长连接这类会长时间双向静默的协议不要设，
#   或者设得比业务心跳间隔大。
#idle_timeout = 300

# 【详细日志】默认 false。
#   默认只在连接建立/结束/出错时打日志，以及每累计 1MB 打一条进度。
#   设成 true 会逐块打印，排查问题时有用，但流量大时日志会暴涨。
#verbose = false
"#
    )
}

/// 配置加载的三种结果
enum LoadOutcome {
    /// 拿到可用配置，可以启动
    Ready(Config),
    /// 用户要求看帮助
    Help,
    /// 首次启动已生成配置文件，等用户编辑后再运行
    Generated,
}

/// 命令行里显式给出的项（None 表示没传，沿用配置文件）
#[derive(Debug, Default)]
struct Overrides {
    listen: Option<String>,
    target: Option<String>,
    max_conns: Option<usize>,
    idle_timeout: Option<u64>,
    verbose: Option<bool>,
    quiet: Option<bool>,
}

/// 加载配置。
/// 优先级：命令行参数 > 配置文件 > 内置默认值。
fn load_config() -> Result<LoadOutcome, String> {
    // 先解析命令行（同时判断是否要打印帮助）
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(LoadOutcome::Help);
    }

    let overrides = match parse_args(&args) {
        Ok(v) => v,
        Err(msg) => {
            // 参数写错了就立刻报错，不要悄悄用配置文件顶上
            return Err(format!(
                "命令行参数有误: {msg}\n\n\
                 如需查看用法，运行：port-forwarder --help"
            ));
        }
    };

    // 读配置文件（可能不存在）
    let file_cfg = match find_config_file() {
        Some(path) => {
            log!("发现配置文件: {}", path.display());
            Some(load_from_file(&path)?)
        }
        None => None,
    };

    match file_cfg {
        // 情况 A：有配置文件，用参数逐项覆盖
        Some(fc) => {
            let used_args = overrides_any(&overrides);

            let listen = overrides.listen.or(fc.listen);
            let target = overrides.target.or(fc.target);

            let listen = normalize_listen(
                listen.ok_or("配置文件缺少 listen，且命令行也没传 --listen")?,
            )?;
            let target = normalize_target(
                target.ok_or("配置文件缺少 target，且命令行也没传 --target")?,
            )?;

            let origin = if used_args {
                "配置文件 + 命令行参数（参数优先）"
            } else {
                "配置文件"
            };

            let max_conns = overrides
                .max_conns
                .or(fc.max_conns)
                .unwrap_or(DEFAULT_MAX_CONNS);
            // 0 会让信号量为空、所有连接都被拒，这显然不是用户想要的结果
            if max_conns == 0 {
                return Err(
                    "max_conns 不能为 0，否则任何连接都会被拒绝。请填一个正整数，例如 1024。"
                        .into(),
                );
            }

            let cfg = Config {
                listen,
                target,
                origin: origin.to_string(),
                max_conns,
                idle_timeout: overrides
                    .idle_timeout
                    .or(fc.idle_timeout)
                    .filter(|s| *s > 0)
                    .map(Duration::from_secs),
                verbose: overrides.verbose.or(fc.verbose).unwrap_or(false),
                quiet: overrides.quiet.unwrap_or(false),
            };

            log!(
                "最终生效 -> listen: {}  target: {}",
                cfg.listen, cfg.target
            );
            Ok(LoadOutcome::Ready(cfg))
        }
        // 情况 B：没有配置文件，首次启动 -> 生成模板
        None => generate_and_fallback(&overrides),
    }
}

fn overrides_any(o: &Overrides) -> bool {
    o.listen.is_some()
        || o.target.is_some()
        || o.max_conns.is_some()
        || o.idle_timeout.is_some()
        || o.verbose.is_some()
        || o.quiet.is_some()
}

/// 没有配置文件时：按参数（或示例值）生成一份，然后用参数启动本次运行
fn generate_and_fallback(overrides: &Overrides) -> Result<LoadOutcome, String> {
    log!("未发现配置文件，本次为首次启动");

    let seed_listen = overrides
        .listen
        .clone()
        .unwrap_or_else(|| "0.0.0.0:9000".to_string());
    let seed_target = overrides
        .target
        .clone()
        .unwrap_or_else(|| "192.168.1.100:80".to_string());

    let from_args = overrides_any(overrides);
    // 只有 listen 和 target 都给了才会真的启动；只给一半只是把值写进模板
    let will_start = overrides.listen.is_some() && overrides.target.is_some();
    let path = config_path(CONFIG_FILE_NAME);

    let write_result = std::fs::write(&path, config_template(&seed_listen, &seed_target));

    match &write_result {
        Ok(()) => {
            log!("已生成配置文件: {}", path.display());
            print_generated(&path, &seed_listen, &seed_target, from_args, will_start);
        }
        Err(e) => {
            log!("生成配置文件失败: {e}");
        }
    }

    // 参数齐全：本次直接按参数跑，不受刚生成的示例值影响
    if let (Some(l), Some(t)) = (&overrides.listen, &overrides.target) {
        let listen = normalize_listen(l.clone())?;
        let target = normalize_target(t.clone())?;
        return Ok(LoadOutcome::Ready(Config {
            listen,
            target,
            origin: "命令行参数".to_string(),
            max_conns: overrides.max_conns.unwrap_or(DEFAULT_MAX_CONNS),
            idle_timeout: overrides
                .idle_timeout
                .filter(|s| *s > 0)
                .map(Duration::from_secs),
            verbose: overrides.verbose.unwrap_or(false),
            quiet: overrides.quiet.unwrap_or(false),
        }));
    }

    // 生成失败且参数不全，说明没有任何可用配置，必须报错
    if let Err(e) = write_result {
        return Err(format!(
            "既没有可用的配置文件，也没有完整的命令行参数。\n\n\
             生成配置文件时出错: {e}\n\
             请检查程序所在目录是否可写，或带上完整参数启动：\n\
             port-forwarder 9000 192.168.1.100 80"
        ));
    }

    // 参数不齐：生成即完成使命，不是错误，提示用户去编辑
    Ok(LoadOutcome::Generated)
}

/// 解析命令行。参数写错返回 Err，用于立刻提示用户。
fn parse_args(args: &[String]) -> Result<Overrides, String> {
    if args.is_empty() {
        return Ok(Overrides::default());
    }

    // 方式一：--listen / --target 等带短横线的选项
    if args.iter().any(|a| a.starts_with('-')) {
        let mut o = Overrides::default();
        let mut it = args.iter();

        while let Some(flag) = it.next() {
            match flag.as_str() {
                // 这两个是开关，不吃取值
                "-v" | "--verbose" => {
                    o.verbose = Some(true);
                    o.quiet = Some(false);
                    continue;
                }
                "-q" | "--quiet" => {
                    o.quiet = Some(true);
                    o.verbose = Some(false);
                    continue;
                }
                _ => {}
            }

            // -h/--help 已在调用方拦掉，其余都必须是「选项 + 取值」
            let value = it
                .next()
                .ok_or_else(|| format!("{flag} 后面缺少取值"))?
                .clone();

            match flag.as_str() {
                "-l" | "--listen" => o.listen = Some(normalize_listen(value)?),
                "-t" | "--target" => o.target = Some(normalize_target(value)?),
                "--max-conns" => {
                    o.max_conns = Some(
                        value
                            .parse::<usize>()
                            .ok()
                            .filter(|n| *n > 0)
                            .ok_or_else(|| format!("--max-conns 需要正整数，收到 {value}"))?,
                    )
                }
                "--idle-timeout" => {
                    o.idle_timeout = Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| format!("--idle-timeout 需要整数秒，收到 {value}"))?,
                    )
                }
                other => return Err(format!("未知参数 {other}")),
            }
        }
        return Ok(o);
    }

    // 方式二：位置参数（本机端口 目标主机 目标端口 / 本机端口 目标主机:端口）
    let mut o = Overrides::default();
    match args.len() {
        2 => {
            o.listen = Some(normalize_listen(args[0].clone())?);
            o.target = Some(normalize_target(args[1].clone())?);
        }
        3 => {
            o.listen = Some(normalize_listen(args[0].clone())?);
            o.target = Some(normalize_target(format!("{}:{}", args[1], args[2]))?);
        }
        n => {
            return Err(format!(
                "需要 2 或 3 个位置参数，实际收到 {n} 个。\n\
                 正确写法：port-forwarder 9000 192.168.1.100 80"
            ))
        }
    }
    Ok(o)
}

/// 配置文件所在目录：可执行文件所在目录。
/// 这样双击、快捷方式、从别的目录用绝对路径启动，读到的都是同一份配置。
fn config_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn config_path(name: &str) -> PathBuf {
    config_dir().join(name)
}

/// 在可执行文件所在目录按候选名查找配置文件
fn find_config_file() -> Option<PathBuf> {
    for name in CONFIG_CANDIDATES {
        let path = config_path(name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// 从配置文件读出的内容。listen/target 可以缺省，由命令行补齐。
#[derive(Debug, Default)]
struct FileConfig {
    listen: Option<String>,
    target: Option<String>,
    max_conns: Option<usize>,
    idle_timeout: Option<u64>,
    verbose: Option<bool>,
}

/// 从 TOML 配置文件读取。支持 UTF-8 BOM（记事本保存的文件常带 BOM）。
fn load_from_file(path: &Path) -> Result<FileConfig, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("读取配置文件 {} 失败: {e}", path.display()))?;

    // 去掉可能存在的 UTF-8 BOM
    let bytes = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF][..])
        .unwrap_or(&bytes);

    let text = std::str::from_utf8(bytes).map_err(|_| {
        format!(
            "配置文件 {} 不是有效的 UTF-8 文本。\n\
             提示：请用记事本「另存为」时把编码选成 UTF-8。",
            path.display()
        )
    })?;

    let value: toml::Value = toml::from_str(text).map_err(|e| {
        format!(
            "配置文件 {} 格式有误: {e}\n\
             提示：字符串要用英文双引号包起来，形如 listen = \"0.0.0.0:9000\"。",
            path.display()
        )
    })?;

    Ok(FileConfig {
        listen: get_string_field(&value, "listen", path)?,
        target: get_string_field(&value, "target", path)?,
        max_conns: get_int_field(&value, "max_conns", path)?,
        idle_timeout: get_int_field(&value, "idle_timeout", path)?.map(|n| n as u64),
        verbose: get_bool_field(&value, "verbose", path)?,
    })
}

/// 取字符串字段；字段不存在返回 None，类型不对报错
fn get_string_field(value: &toml::Value, key: &str, path: &Path) -> Result<Option<String>, String> {
    match value.get(key) {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(format!(
            "配置文件 {} 的 {key} 必须是字符串（要用双引号），当前是 {other}",
            path.display()
        )),
    }
}

/// 取非负整数字段
fn get_int_field(value: &toml::Value, key: &str, path: &Path) -> Result<Option<usize>, String> {
    match value.get(key) {
        None => Ok(None),
        Some(toml::Value::Integer(n)) if *n >= 0 => Ok(Some(*n as usize)),
        Some(other) => Err(format!(
            "配置文件 {} 的 {key} 必须是非负整数（不要加引号），当前是 {other}",
            path.display()
        )),
    }
}

/// 取布尔字段
fn get_bool_field(value: &toml::Value, key: &str, path: &Path) -> Result<Option<bool>, String> {
    match value.get(key) {
        None => Ok(None),
        Some(toml::Value::Boolean(b)) => Ok(Some(*b)),
        Some(other) => Err(format!(
            "配置文件 {} 的 {key} 必须是 true 或 false（不要加引号），当前是 {other}",
            path.display()
        )),
    }
}

// ============================ 地址规范化 ============================

/// 只给了端口时补全为 0.0.0.0:端口（方便局域网其它机器访问）
fn normalize_listen(raw: String) -> Result<String, String> {
    let v = raw.trim().to_string();
    if v.is_empty() {
        return Err("监听地址为空".into());
    }
    let addr = if v.parse::<u16>().is_ok() {
        format!("0.0.0.0:{v}")
    } else if let Some(port) = v.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        v
    };
    addr.parse::<std::net::SocketAddr>()
        .map(|_| addr.clone())
        .map_err(|_| format!("监听地址格式不正确: {addr}（示例 0.0.0.0:9000）"))
}

fn normalize_target(raw: String) -> Result<String, String> {
    let v = raw.trim().to_string();
    if v.is_empty() {
        return Err("目标地址为空".into());
    }

    let (host, port) = match v.rsplit_once(':') {
        Some((host, port)) => (host, port),
        None => {
            return Err(format!(
                "目标地址需带端口: {v}（示例 192.168.1.100:80）"
            ))
        }
    };

    if host.is_empty() {
        return Err(format!("目标地址缺少主机名: {v}"));
    }
    if host.contains(char::is_whitespace) {
        return Err(format!("目标主机名不能包含空格: {host}"));
    }
    if let Some(bad) = host.chars().find(|c| {
        !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '[' | ']' | ':'))
    }) {
        return Err(format!(
            "目标主机名包含非法字符 '{bad}': {host}（只能是字母、数字、点、横线、下划线）"
        ));
    }

    port.parse::<u16>()
        .map_err(|_| format!("目标端口不合法: {port}（应为 1~65535）"))?;

    Ok(v)
}

// ============================ 提示输出 ============================

/// 启动成功的大字提示
fn print_ok(local: &str, target: &str, origin: &str, cfg: &Config) {
    let line = "=".repeat(64);
    println!("\n{line}");
    println!("  启动成功 — 端口转发已就绪");
    println!("  本机监听 : {local}");
    println!("  转发目标 : {target}");
    println!("  配置来源 : {origin}");
    println!("  并发上限 : {}", cfg.max_conns);
    match cfg.idle_timeout {
        Some(t) => println!("  空闲超时 : {} 秒", t.as_secs()),
        None => println!("  空闲超时 : 不限制"),
    }
    println!("  日志模式 : {}", if cfg.verbose {
        "逐块详细"
    } else if cfg.quiet {
        "仅连接级（无进度）"
    } else {
        "摘要 + 每 1MB 进度"
    });
    println!("{line}\n");
}

/// 绑定失败时生成诊断信息。端口被占用时直接指名占用的进程。
fn bind_error_message(addr: &str, err: &std::io::Error) -> String {
    let port = addr.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());

    // 10048 = WSAEADDRINUSE，Windows 上「端口已被占用」
    let is_addr_in_use = err.raw_os_error() == Some(10048);

    if is_addr_in_use && let Some(port) = port {
        let owners = port_owner::who_listens_on(port);
        if !owners.is_empty() {
            let mut msg = format!("端口 {port} 已被占用，无法监听。\n");
            msg.push_str("\n占用该端口的程序：\n");
            for o in &owners {
                msg.push_str(&format!("  - {}（PID {}）\n", o.name, o.pid));
            }

            // taskkill 的多个 PID 要写成 /PID a /PID b，不能只给一次 /PID
            let taskkill = owners
                .iter()
                .map(|o| format!("/PID {}", o.pid))
                .collect::<Vec<_>>()
                .join(" ");

            msg.push_str(&format!(
                "\n处理办法（任选一种）：\n\
                 1) 结束上面的程序，命令行执行：\n     \
                    taskkill {taskkill} /F\n   \
                 （也可以在任务管理器里按 PID 找到它再结束）\n\
                 2) 换一个端口：改配置文件里的 listen，或启动时传 --listen 其它端口"
            ));
            return msg;
        }

        // 端口确实被占，但查不到进程（权限不足或系统保留端口）
        return format!(
            "端口 {port} 已被占用，但查不到是哪个进程（可能需要管理员权限）。\n\n\
             处理办法：换个端口，或运行 `netstat -ano | findstr :{port}` 自行查看。"
        );
    }

    // 「拒绝访问」通常是端口落在系统保留区间（Windows 的 excludedportrange）
    if err.raw_os_error() == Some(10013) {
        return format!(
            "无法绑定 {addr}：拒绝访问。\n\n\
             常见原因：\n\
             1) 该端口在系统保留区间内（Hyper-V / WSL / Docker 会预留端口段）；\n\
             2) 权限不足，1024 以下端口通常需要管理员身份。\n\n\
             处理办法：换一个 10000 以上的端口，或用管理员身份运行。"
        );
    }

    format!(
        "无法监听 {addr}: {err}\n\n\
         可能原因：地址格式不被系统接受，或该 IP 不属于本机。\n\
         提示：监听所有网卡请写 0.0.0.0:{port_text}",
        port_text = port.map(|p| p.to_string()).unwrap_or_else(|| "端口".into())
    )
}

/// 失败时补一句提示，告诉用户怎么查用法
fn print_usage_hint() {
    println!("提示：运行 port-forwarder --help 可查看完整用法。\n");
}

/// 首次生成配置文件后的醒目提示
fn print_generated(
    path: &Path,
    listen: &str,
    target: &str,
    from_args: bool,
    will_start: bool,
) {
    let line = "-".repeat(64);
    println!("\n{line}");
    println!("  首次启动，已生成配置文件");
    println!("{line}");
    println!("  文件位置 : {}", path.display());
    println!("  本机监听 : {listen}");
    println!("  转发目标 : {target}");
    println!("{line}");
    if will_start {
        println!("  已按命令行参数填入，本次直接启动。");
        println!("  以后想改地址，编辑上面的文件即可，不必再带参数。");
    } else if from_args {
        // 只给了部分参数：值写进去了，但还不能启动
        println!("  已把命令行给出的项填入，但还缺少另一项。");
        println!("  请补全上面的地址，然后重新运行程序。");
    } else {
        println!("  请先编辑该文件，把 listen 和 target 改成实际地址，");
        println!("  然后重新运行程序。文件里每一项都有中文说明。");
    }
    println!("{line}\n");
}

fn print_ok_stop() {
    let line = "=".repeat(64);
    println!("\n{line}");
    println!("  已停止 — 转发服务正常退出");
    println!("{line}\n");
}

/// 启动失败的大字提示，明确写出原因和后续动作
fn print_fail(reason: &str) {
    let line = "!".repeat(64);
    println!("\n{line}");
    println!("  启动失败");
    println!("{line}");
    for row in reason.lines() {
        if row.is_empty() {
            println!();
        } else {
            println!("  {row}");
        }
    }
    println!("{line}\n");
}

fn print_usage() {
    println!(
        "\
端口转发工具：把本机监听端口上的所有 TCP 请求原样转发到远端主机端口

用法:
  port-forwarder                                  读取配置文件
  port-forwarder --listen <本机监听地址> --target <目标地址>
  port-forwarder <本机端口> <目标主机> <目标端口>
  port-forwarder <本机端口> <目标主机:端口>

可选参数:
  -v, --verbose           逐块打印转发日志（默认只打摘要，每 1MB 一条进度）
  -q, --quiet             关闭进度日志，只保留连接建立/结束/出错
                          （与 -v 同时给时，以后出现的为准）
      --max-conns <N>     最大并发连接数，默认 {max_conns}，必须 ≥ 1
      --idle-timeout <秒> 双向无数据超过该时长就断开，默认不限制（0 也表示不限制）

配置文件:
  文件名 {file}，位置在可执行文件所在目录（不是当前工作目录）。
  首次启动时若没有该文件，程序会自动生成一份，里面每一项都有中文注释。
  可选配置项：max_conns、idle_timeout、verbose，都有默认值。

优先级:
  命令行参数 > 配置文件 > 内置默认值
  只传其中一项时，其余项仍从配置文件读取。
  例：配置文件写 target = \"a:80\"，启动传 --target b:90，
      实际生效 b:90。

配置内容示例:
  listen = \"0.0.0.0:9000\"
  target = \"192.168.1.100:80\"
  #max_conns = 1024
  #idle_timeout = 300
  #verbose = false

示例:
  port-forwarder --listen 0.0.0.0:9000 --target 192.168.1.100:80
  port-forwarder 9000 192.168.1.100 80
  port-forwarder --idle-timeout 600 --max-conns 256

说明:
  纯 TCP 字节流转发，不解析上层协议，HTTP/WebSocket/数据库协议均可直通。
  连接建立、结束、出错都会打印日志；传输过程按 1MB 打进度，
  加 --verbose 可切换为逐块详细日志。
",
        file = CONFIG_CANDIDATES[0],
        max_conns = DEFAULT_MAX_CONNS
    );
}

// ============================ 窗口驻留 ============================

/// 从资源管理器双击启动时，等用户按回车再关窗口，避免报错一闪而过。
/// 从已有的 cmd 窗口启动时直接退出，不干扰命令行使用。
fn pause_before_exit() {
    if !std::io::stdin().is_terminal() {
        return;
    }
    if !owns_console() {
        return;
    }
    println!("按回车键关闭窗口…");
    let mut buf = String::new();
    let _ = std::io::stdin().read_line(&mut buf);
}

/// 判断当前进程是否是控制台的唯一使用者（即由双击启动、独占一个新窗口）
#[cfg(windows)]
fn owns_console() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    }

    let mut list = [0u32; 4];
    let n = unsafe { GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32) };
    // 1 = 只有自己（双击启动）；>1 = 还有 cmd/powershell 等父进程
    n <= 1
}

#[cfg(not(windows))]
fn owns_console() -> bool {
    false
}
