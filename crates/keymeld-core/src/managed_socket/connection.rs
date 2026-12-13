use super::config::TimeoutConfig;
use crate::managed_socket::metrics::ConnectionMetrics;
use anyhow::{anyhow, Result};
use bincode;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io::ErrorKind,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::mpsc,
    time::timeout,
};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

// Re-export SocketStream for client-side use
pub use super::transport::SocketStream;

use super::metrics::{MetricsTracker, RequestRateTracker};

type RequestWithResponse<C, R> = (Request<C>, mpsc::Sender<R>);
type RequestSender<C, R> = mpsc::Sender<RequestWithResponse<C, R>>;

// Application-level message framing protocol:
// Each message is prefixed with a 4-byte big-endian u32 indicating the message length.
// This is NOT a VSockets protocol requirement - VSockets are just the transport layer.
// We use this for reliable message boundaries over the stream.
const FRAME_HEADER_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Connection is actively processing requests
    Active,
    /// Connection is idle but ready
    Idle,
    /// Connection has failed and needs reconnection
    Failed,
    /// Connection is being established
    Connecting,
    /// Connection is gracefully shutting down
    Disconnecting,
}

pub enum ConnectionHandler<C, R> {
    Server(ServerHandler<C, R>),
    Client(ClientHandler<C, R>),
}

impl<C, R> ConnectionHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    pub async fn handle_connection<S>(
        self,
        stream: S,
        active_connections: Arc<AtomicU32>,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        match self {
            ConnectionHandler::Server(handler) => {
                handler
                    .handle_connection(
                        stream,
                        active_connections,
                        request_rate_tracker,
                        timeout_config,
                    )
                    .await
            }
            ConnectionHandler::Client(handler) => {
                handler
                    .handle_connection(
                        stream,
                        active_connections,
                        request_rate_tracker,
                        timeout_config,
                    )
                    .await
            }
        }
    }
}

pub struct ServerHandler<C, R> {
    command_handler: Arc<dyn ServerCommandHandler<C, R>>,
    metrics: Arc<MetricsTracker>,
}

impl<C, R> ServerHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> Deserialize<'de> + 'static,
    R: Clone + Send + Sync + Serialize + 'static,
{
    pub fn new(
        command_handler: Arc<dyn ServerCommandHandler<C, R>>,
        metrics: Arc<MetricsTracker>,
    ) -> Self {
        Self {
            command_handler,
            metrics,
        }
    }

    async fn handle_connection<S>(
        self,
        stream: S,
        active_connections: Arc<AtomicU32>,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // Increment active connections count
        active_connections.fetch_add(1, Ordering::AcqRel);
        debug!(
            "Server connection established. Active connections: {}",
            active_connections.load(Ordering::Acquire)
        );

        let result = self
            .handle_connection_inner(stream, request_rate_tracker, timeout_config)
            .await;

        // Decrement active connections count
        active_connections.fetch_sub(1, Ordering::AcqRel);
        debug!(
            "Server connection closed. Active connections: {}",
            active_connections.load(Ordering::Acquire)
        );

        result
    }

    async fn handle_connection_inner<S>(
        self,
        stream: S,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (response_tx, response_rx) =
            mpsc::channel::<Response<R>>(timeout_config.max_channel_size);

        // Split stream into separate read/write halves to prevent race conditions
        // when select! cancels a read future while a write is pending
        let (reader, writer) = tokio::io::split(stream);

        // Spawn read task for receiving requests
        let command_handler = self.command_handler.clone();
        let read_rate_tracker = request_rate_tracker.clone();
        let read_timeout = timeout_config.clone();
        let read_response_tx = response_tx.clone();
        let read_task = tokio::spawn(async move {
            Self::handle_server_read_task(
                reader,
                command_handler,
                read_rate_tracker,
                read_timeout,
                read_response_tx,
            )
            .await
        });

        // Spawn write task for sending responses
        let write_timeout = timeout_config.clone();
        let write_task = tokio::spawn(async move {
            Self::handle_server_write_task(writer, response_rx, write_timeout).await
        });

        // Wait for either task to complete (or fail), then stop the other:
        // a detached half would keep the socket open.
        let (mut read_task, mut write_task) = (read_task, write_task);
        tokio::select! {
            read_result = &mut read_task => {
                match read_result {
                    Ok(Ok(())) => debug!("Server read task completed successfully"),
                    Ok(Err(e)) => error!("Server read task error: {e}"),
                    Err(e) => error!("Server read task panicked: {e}"),
                }
            }
            write_result = &mut write_task => {
                match write_result {
                    Ok(Ok(())) => debug!("Server write task completed successfully"),
                    Ok(Err(e)) => error!("Server write task error: {e}"),
                    Err(e) => error!("Server write task panicked: {e}"),
                }
            }
        }
        read_task.abort();
        write_task.abort();

        debug!("Server connection handler completed successfully");
        Ok(())
    }

    async fn handle_server_read_task<S>(
        mut reader: ReadHalf<S>,
        command_handler: Arc<dyn ServerCommandHandler<C, R>>,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
        response_tx: mpsc::Sender<Response<R>>,
    ) -> Result<()>
    where
        S: AsyncRead + Send + 'static,
    {
        let mut buffer = vec![0u8; FRAME_HEADER_SIZE];

        loop {
            match Self::read_request_from_reader(&mut reader, &mut buffer, &timeout_config).await {
                Ok(Some(request)) => {
                    Self::spawn_request_handler(
                        &command_handler,
                        &request_rate_tracker,
                        request,
                        response_tx.clone(),
                    );
                }
                Ok(None) => {
                    debug!("Server connection closed by client - ending request processing loop");
                    break;
                }
                Err(e) => {
                    error!("Error reading request: {e}");
                    return Err(e);
                }
            }
        }

        debug!("Server read task completed");
        Ok(())
    }

    async fn handle_server_write_task<S>(
        mut writer: WriteHalf<S>,
        mut response_rx: mpsc::Receiver<Response<R>>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncWrite + Send + 'static,
    {
        while let Some(response) = response_rx.recv().await {
            if let Err(e) =
                Self::send_response_to_writer(&mut writer, response, &timeout_config).await
            {
                error!("Error sending response: {e}");
                return Err(e);
            }
        }

        debug!("Server write task completed - response channel closed");
        Ok(())
    }

    async fn read_request_from_reader<S>(
        reader: &mut ReadHalf<S>,
        buffer: &mut [u8],
        timeout_config: &TimeoutConfig,
    ) -> Result<Option<Request<C>>>
    where
        S: AsyncRead,
    {
        match timeout(
            timeout_config.network_read_timeout(),
            reader.read_exact(buffer),
        )
        .await
        {
            Ok(Ok(_)) => {
                let message_len =
                    u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;

                if message_len > timeout_config.max_message_size_bytes {
                    return Err(anyhow!("Message too large: {message_len} bytes"));
                }

                let mut message_buffer = vec![0u8; message_len];
                match timeout(
                    timeout_config.network_read_timeout(),
                    reader.read_exact(&mut message_buffer),
                )
                .await
                {
                    Ok(Ok(_)) => match bincode::deserialize::<Request<C>>(&message_buffer) {
                        Ok(request) => Ok(Some(request)),
                        Err(e) => {
                            error!("Failed to deserialize request: {e}");
                            Err(anyhow!("Failed to deserialize request: {e}"))
                        }
                    },
                    Ok(Err(e)) => Err(anyhow!("Failed to read message body: {e}")),
                    Err(_) => Err(anyhow!("Timeout reading message body")),
                }
            }
            Ok(Err(e)) => {
                if e.kind() == ErrorKind::UnexpectedEof {
                    Ok(None)
                } else {
                    Err(anyhow!("Failed to read message header: {e}"))
                }
            }
            // No request for the whole read timeout: the peer left the
            // connection idle, so close it like an orderly shutdown.
            Err(_) => {
                debug!("Closing server connection idle for the read timeout");
                Ok(None)
            }
        }
    }

    async fn send_response_to_writer<S>(
        writer: &mut WriteHalf<S>,
        response: Response<R>,
        timeout_config: &TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncWrite,
    {
        let response_data = bincode::serialize(&response)
            .map_err(|e| anyhow!("Failed to serialize response: {e}"))?;

        let length_bytes = (response_data.len() as u32).to_be_bytes();

        timeout(
            timeout_config.network_write_timeout(),
            writer.write_all(&length_bytes),
        )
        .await
        .map_err(|e| anyhow!("Timeout writing response length: {e}"))?
        .map_err(|e| anyhow!("Failed to write response length: {e}"))?;

        timeout(
            timeout_config.network_write_timeout(),
            writer.write_all(&response_data),
        )
        .await
        .map_err(|e| anyhow!("Timeout writing response data: {e}"))?
        .map_err(|e| anyhow!("Failed to write response data: {e}"))?;

        Ok(())
    }

    pub fn get_metrics(&self) -> ConnectionMetrics {
        self.metrics.get_metrics()
    }
}

impl<C, R> ServerHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> Deserialize<'de> + 'static,
    R: Clone + Send + Sync + Serialize + 'static,
{
    fn spawn_request_handler(
        command_handler: &Arc<dyn ServerCommandHandler<C, R>>,
        rate_tracker: &Arc<RequestRateTracker>,
        request: Request<C>,
        response_tx: mpsc::Sender<Response<R>>,
    ) {
        let command_handler = command_handler.clone();
        let rate_tracker = rate_tracker.clone();
        let request_id = request.request_id;
        let command = request.command;

        tokio::spawn(async move {
            let response = match command_handler.handle_command(command).await {
                Ok(response) => response,
                Err(e) => {
                    // This should not happen — implementations should catch errors
                    // and return them as part of the response type (e.g. EnclaveOutcome::Error).
                    // If we get here, there's no way to send a typed error response,
                    // so log loudly. The caller will see a channel close / timeout.
                    error!(
                        "BUG: request {} returned Err from handle_command (should return error as Ok variant): {}",
                        request_id, e
                    );
                    return;
                }
            };

            // Record request in the rate tracker and server metrics
            rate_tracker.record_request();

            let response_msg = Response {
                request_id,
                response,
            };

            let send_start = std::time::Instant::now();
            match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                response_tx.send(response_msg),
            )
            .await
            {
                Ok(Ok(())) => {
                    let send_duration = send_start.elapsed();
                    if send_duration > std::time::Duration::from_millis(100) {
                        warn!(
                            "Slow channel send for request {}: took {:?}",
                            request_id, send_duration
                        );
                    }
                }
                Ok(Err(e)) => {
                    error!("Failed to send response for request {}: {}", request_id, e);
                }
                Err(_) => {
                    error!(
                        "Channel send timeout for request {} after 5s - possible channel deadlock!",
                        request_id
                    );
                }
            }
        });
    }
}

pub struct ClientHandler<C, R> {
    request_rx: mpsc::Receiver<RequestWithResponse<C, R>>,
    metrics: Arc<MetricsTracker>,
}

impl<C, R> ClientHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    pub fn new(
        metrics: Arc<MetricsTracker>,
        max_channel_size: usize,
    ) -> (Self, RequestSender<C, R>) {
        let (request_tx, request_rx) = mpsc::channel(max_channel_size);

        info!(
            "Created request channel with capacity {} for client connection",
            max_channel_size
        );

        let handler = Self {
            request_rx,
            metrics,
        };

        (handler, request_tx)
    }

    async fn handle_connection<S>(
        self,
        stream: S,
        active_connections: Arc<AtomicU32>,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // Increment active connections count
        active_connections.fetch_add(1, Ordering::AcqRel);
        debug!(
            "Client connection established. Active connections: {}",
            active_connections.load(Ordering::Acquire)
        );

        let result = self
            .handle_connection_inner(stream, request_rate_tracker, timeout_config)
            .await;

        // Decrement active connections count
        active_connections.fetch_sub(1, Ordering::AcqRel);
        debug!(
            "Client connection closed. Active connections: {}",
            active_connections.load(Ordering::Acquire)
        );

        result
    }

    async fn handle_connection_inner<S>(
        self,
        stream: S,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);

        debug!("Starting client connection with read/write tasks");

        // Track pending requests for correlation with latency tracking
        let pending_requests: Arc<DashMap<u128, (mpsc::Sender<R>, Instant)>> =
            Arc::new(DashMap::new());

        // Spawn read task for receiving responses
        let read_pending = pending_requests.clone();
        let read_timeout = timeout_config.clone();
        let read_metrics = self.metrics.clone();
        let read_rate_tracker = request_rate_tracker.clone();
        let read_task = tokio::spawn(async move {
            Self::handle_read_task(
                reader,
                read_pending,
                read_timeout,
                read_metrics,
                read_rate_tracker,
            )
            .await
        });

        // Spawn write task for sending requests
        let write_pending = pending_requests.clone();
        let write_timeout = timeout_config.clone();
        let write_metrics = self.metrics.clone();
        let write_rate_tracker = request_rate_tracker.clone();
        let request_rx = self.request_rx;
        let write_task = tokio::spawn(async move {
            Self::handle_write_task(
                writer,
                request_rx,
                write_pending,
                write_timeout,
                write_metrics,
                write_rate_tracker,
            )
            .await
        });

        // Wait for either task to complete (or fail), then stop the other,
        // so the request channel closes and the pool sees a dead connection.
        let (mut read_task, mut write_task) = (read_task, write_task);
        tokio::select! {
            read_result = &mut read_task => {
                match read_result {
                    Ok(Ok(())) => debug!("Client read task completed successfully"),
                    Ok(Err(e)) => error!("Client read task error: {e}"),
                    Err(e) => error!("Client read task panicked: {e}"),
                }
            }
            write_result = &mut write_task => {
                match write_result {
                    Ok(Ok(())) => debug!("Client write task completed successfully"),
                    Ok(Err(e)) => error!("Client write task error: {e}"),
                    Err(e) => error!("Client write task panicked: {e}"),
                }
            }
        }
        read_task.abort();
        write_task.abort();

        Ok(())
    }

    async fn handle_read_task<S>(
        mut reader: ReadHalf<S>,
        pending_requests: Arc<DashMap<u128, (mpsc::Sender<R>, Instant)>>,
        timeout_config: TimeoutConfig,
        metrics: Arc<MetricsTracker>,
        request_rate_tracker: Arc<RequestRateTracker>,
    ) -> Result<()>
    where
        S: AsyncRead + Send + 'static,
    {
        let mut buffer = vec![0u8; FRAME_HEADER_SIZE];

        loop {
            // Read message header
            match timeout(
                timeout_config.network_read_timeout(),
                reader.read_exact(&mut buffer),
            )
            .await
            {
                Ok(Ok(_)) => {
                    let message_len =
                        u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;

                    if message_len > timeout_config.max_message_size_bytes {
                        // The unread body would be parsed as the next frame header.
                        error!("Message too large: {message_len} bytes; closing connection");
                        break;
                    }

                    // Read message body
                    let mut message_buffer = vec![0u8; message_len];
                    match timeout(
                        timeout_config.network_read_timeout(),
                        reader.read_exact(&mut message_buffer),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {
                            match bincode::deserialize::<Response<R>>(&message_buffer) {
                                Ok(response) => {
                                    let request_id = response.request_id;

                                    // Find the pending request sender and calculate latency
                                    if let Some((_, (sender, start_time))) =
                                        pending_requests.remove(&request_id)
                                    {
                                        let latency = start_time.elapsed();
                                        let send_start = std::time::Instant::now();
                                        match tokio::time::timeout(
                                            std::time::Duration::from_secs(3),
                                            sender.send(response.response),
                                        )
                                        .await
                                        {
                                            Ok(Ok(())) => {
                                                let send_duration = send_start.elapsed();
                                                if send_duration
                                                    > std::time::Duration::from_millis(50)
                                                {
                                                    warn!("Slow response channel send for request {}: took {:?}",
                                                          request_id, send_duration);
                                                }
                                                metrics.record_successful_request(latency);
                                                request_rate_tracker.record_request();
                                            }
                                            Ok(Err(e)) => {
                                                error!(
                                                    "Failed to send response for request {}: {}",
                                                    request_id, e
                                                );
                                                metrics.record_failed_request();
                                            }
                                            Err(_) => {
                                                error!("Response channel send timeout for request {} after 3s - possible channel deadlock!", request_id);
                                                metrics.record_failed_request();
                                            }
                                        }
                                    } else {
                                        warn!(
                                            "Received response for unknown request {}",
                                            request_id
                                        );
                                    }
                                }
                                Err(e) => {
                                    error!("Failed to deserialize response: {e}");
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            error!("Failed to read message body: {e}");
                            break;
                        }
                        Err(_) => {
                            error!("Timeout reading message body");
                            break;
                        }
                    }
                }
                Ok(Err(e)) => {
                    if e.kind() == ErrorKind::UnexpectedEof {
                        debug!("Client read task - connection closed by server");
                    } else {
                        error!("Client read task - failed to read message header: {e}");
                    }
                    break;
                }
                Err(_) => {
                    debug!("Closing client connection idle for the read timeout");
                    break;
                }
            }
        }

        debug!("Client read task completed");
        Ok(())
    }

    async fn handle_write_task<S>(
        mut writer: WriteHalf<S>,
        mut request_rx: mpsc::Receiver<RequestWithResponse<C, R>>,
        pending_requests: Arc<DashMap<u128, (mpsc::Sender<R>, Instant)>>,
        timeout_config: TimeoutConfig,
        metrics: Arc<MetricsTracker>,
        request_rate_tracker: Arc<RequestRateTracker>,
    ) -> Result<()>
    where
        S: AsyncWrite + Send + 'static,
    {
        while let Some((request, response_sender)) = request_rx.recv().await {
            let request_id = request.request_id;
            let start_time = Instant::now();

            // Store the response sender with timestamp for correlation
            pending_requests.insert(request_id, (response_sender, start_time));

            // Serialize and send the request
            match bincode::serialize(&request) {
                Ok(request_data) => {
                    if let Err(e) =
                        Self::send_message(&mut writer, &request_data, &timeout_config).await
                    {
                        error!("Failed to send request {}: {}", request_id, e);
                        // Remove from pending requests and notify sender of failure
                        if let Some((_, (sender, _start_time))) =
                            pending_requests.remove(&request_id)
                        {
                            error!(
                                "Failed to remove request from pending collection {}",
                                request_id
                            );
                            // Can't send generic error - just drop the sender
                            drop(sender);
                        }
                        metrics.record_failed_request();
                    } else {
                        request_rate_tracker.record_request();
                    }
                }
                Err(e) => {
                    error!("Failed to serialize request {}: {}", request_id, e);
                    // Remove from pending and notify failure
                    if let Some((_, (sender, _start_time))) = pending_requests.remove(&request_id) {
                        error!(
                            "Failed to remove request from pending collection {}",
                            request_id
                        );
                        // Can't send generic error - just drop the sender
                        drop(sender);
                    }
                    metrics.record_failed_request();
                }
            }
        }

        debug!("Client write task completed - request channel closed");
        Ok(())
    }

    async fn send_message<S>(
        writer: &mut WriteHalf<S>,
        message_data: &[u8],
        timeout_config: &TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncWrite,
    {
        let message_size = message_data.len();

        // Log message size for optimization tracking
        if message_size > 1024 * 1024 {
            // Log messages > 1MB
            warn!(
                "Large message being sent: {} bytes ({:.2} MB)",
                message_size,
                message_size as f64 / (1024.0 * 1024.0)
            );
        } else if message_size > 100 * 1024 {
            // Log messages > 100KB
            debug!(
                "Medium message being sent: {} bytes ({} KB)",
                message_size,
                message_size / 1024
            );
        }

        // Check message size before sending to prevent enclave rejection
        if message_size > timeout_config.max_message_size_bytes {
            return Err(anyhow!(
                "Message too large before sending: {} bytes (max {})",
                message_size,
                timeout_config.max_message_size_bytes
            ));
        }

        let length_bytes = (message_data.len() as u32).to_be_bytes();

        timeout(
            timeout_config.network_write_timeout(),
            writer.write_all(&length_bytes),
        )
        .await
        .map_err(|e| anyhow!("Timeout writing message length: {e}"))?
        .map_err(|e| anyhow!("Failed to write message length: {e}"))?;

        timeout(
            timeout_config.network_write_timeout(),
            writer.write_all(message_data),
        )
        .await
        .map_err(|e| anyhow!("Timeout writing message data: {e}"))?
        .map_err(|e| anyhow!("Failed to write message data: {e}"))?;

        Ok(())
    }

    pub fn get_metrics(&self) -> ConnectionMetrics {
        self.metrics.get_metrics()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request<C> {
    pub request_id: u128,
    pub command: C,
}

impl<C> From<C> for Request<C> {
    fn from(command: C) -> Self {
        Self {
            request_id: uuid::Uuid::now_v7().as_u128(),
            command,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response<R> {
    pub request_id: u128,
    pub response: R,
}

impl<R> Response<R> {
    pub fn from_with_id(request_id: u128, response: R) -> Self {
        Self {
            request_id,
            response,
        }
    }
}

pub trait ServerCommandHandler<C, R>: Send + Sync {
    fn handle_command(
        &self,
        command: C,
    ) -> Pin<Box<dyn Future<Output = Result<R, anyhow::Error>> + Send + '_>>;
}

pub struct MultiplexedConnectionHandler<C, R> {
    handler: ConnectionHandler<C, R>,
    active_connections: Arc<AtomicU32>,
    pub metrics: Arc<MetricsTracker>,
}

impl<C, R> MultiplexedConnectionHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    pub fn new(
        handler: ConnectionHandler<C, R>,
        active_connections: Arc<AtomicU32>,
        metrics: Arc<MetricsTracker>,
    ) -> Self {
        Self {
            handler,
            active_connections,
            metrics,
        }
    }

    pub async fn handle<S>(
        self,
        stream: S,
        request_rate_tracker: Arc<RequestRateTracker>,
        timeout_config: TimeoutConfig,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.active_connections.fetch_add(1, Ordering::AcqRel);
        info!("New multiplexed connection established");

        let result = self
            .handler
            .handle_connection(
                stream,
                self.active_connections.clone(),
                request_rate_tracker,
                timeout_config,
            )
            .await;

        self.active_connections.fetch_sub(1, Ordering::AcqRel);
        info!("Multiplexed connection closed");

        result
    }

    pub fn get_metrics(&self) -> ConnectionMetrics {
        self.metrics.get_metrics()
    }

    pub fn is_healthy(&self) -> bool {
        self.get_metrics().is_healthy()
    }
}

pub fn create_server_handler<C, R>(
    command_handler: Arc<dyn ServerCommandHandler<C, R>>,
    active_connections: Arc<AtomicU32>,
) -> MultiplexedConnectionHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    let metrics = Arc::new(MetricsTracker::new());
    let server_handler = ServerHandler::new(command_handler, metrics.clone());
    let handler = ConnectionHandler::Server(server_handler);
    MultiplexedConnectionHandler::new(handler, active_connections, metrics)
}

pub fn create_client_handler<C, R>(
    active_connections: Arc<AtomicU32>,
    timeout_config: &TimeoutConfig,
) -> (MultiplexedConnectionHandler<C, R>, RequestSender<C, R>)
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    let metrics = Arc::new(MetricsTracker::new());
    let (client_handler, request_tx) =
        ClientHandler::new(metrics.clone(), timeout_config.max_channel_size);
    let handler = ConnectionHandler::Client(client_handler);
    let connection_handler =
        MultiplexedConnectionHandler::new(handler, active_connections, metrics);

    (connection_handler, request_tx)
}

pub struct Client<C, R> {
    request_tx: RequestSender<C, R>,
    timeout_config: TimeoutConfig,
    metrics: Arc<MetricsTracker>,
    /// Requests sent and not yet answered: the connection's load.
    in_flight: Arc<AtomicU32>,
}

/// Counts a request as in flight until it is answered, fails or is dropped.
struct InFlight(Arc<AtomicU32>);

impl InFlight {
    fn start(count: &Arc<AtomicU32>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<C, R> Client<C, R>
where
    C: Clone + Send + Sync,
    R: Clone + Send + Sync,
{
    pub fn new(
        request_tx: RequestSender<C, R>,
        timeout_config: TimeoutConfig,
        metrics: Arc<MetricsTracker>,
    ) -> Self {
        Self {
            request_tx,
            timeout_config,
            metrics,
            in_flight: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Requests sent on this connection and not yet answered.
    pub fn in_flight(&self) -> u32 {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Whether the connection's tasks have ended; no request can succeed.
    pub fn is_closed(&self) -> bool {
        self.request_tx.is_closed()
    }

    pub async fn send_request(&self, request: Request<C>) -> Result<R> {
        let _in_flight = InFlight::start(&self.in_flight);
        let (response_tx, mut response_rx) = mpsc::channel(self.timeout_config.max_channel_size);

        debug!(
            "Created response channel with capacity {} for request {}",
            self.timeout_config.max_channel_size, request.request_id
        );

        let send_start = std::time::Instant::now();
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.request_tx.send((request.clone(), response_tx)),
        )
        .await
        {
            Ok(Ok(())) => {
                let send_duration = send_start.elapsed();
                if send_duration > std::time::Duration::from_millis(500) {
                    warn!(
                        "Slow request channel send for {}: took {:?} (possible channel congestion)",
                        request.request_id, send_duration
                    );
                }
            }
            Ok(Err(e)) => {
                return Err(anyhow!(
                    "Connection closed - unable to send request {}: {}",
                    request.request_id,
                    e
                ));
            }
            Err(_) => {
                return Err(anyhow!(
                    "Request channel send timeout for {} after 10s - channel deadlock detected!",
                    request.request_id
                ));
            }
        }

        debug!("Request {} queued for sending", request.request_id);

        let timeout_duration = self.timeout_config.vsock_timeout();
        tokio::time::timeout(timeout_duration, response_rx.recv())
            .await
            .map_err(|e| {
                anyhow!(
                    "Request {} timed out after {:?} {}",
                    request.request_id,
                    timeout_duration,
                    e
                )
            })?
            .ok_or(anyhow!(
                "Response channel closed for request {}",
                request.request_id
            ))
    }

    pub fn is_connected(&self) -> bool {
        !self.request_tx.is_closed()
    }

    pub fn get_metrics(&self) -> ConnectionMetrics {
        self.metrics.get_metrics()
    }

    pub fn is_healthy(&self) -> bool {
        self.is_connected() && self.get_metrics().is_healthy()
    }

    pub fn connection_state(&self) -> ConnectionState {
        if !self.is_connected() {
            ConnectionState::Failed
        } else if self.get_metrics().requests_in_current_window > 0 {
            ConnectionState::Active
        } else {
            ConnectionState::Idle
        }
    }

    pub fn create_request(&self, command: C) -> Request<C> {
        Request {
            request_id: Uuid::now_v7().as_u128(),
            command,
        }
    }
}

pub fn create_client_with_wrapper<C, R>(
    active_connections: Arc<AtomicU32>,
    timeout_config: &TimeoutConfig,
) -> (MultiplexedConnectionHandler<C, R>, Client<C, R>)
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    let (connection_handler, request_tx) =
        create_client_handler(active_connections, timeout_config);

    let metrics = connection_handler.metrics.clone();
    let client = Client::new(request_tx, timeout_config.clone(), metrics);
    (connection_handler, client)
}

impl<C, R> MultiplexedConnectionHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    pub fn connection_state(&self) -> ConnectionState {
        let metrics = self.get_metrics();
        if metrics.requests_in_current_window > 0 {
            ConnectionState::Active
        } else if metrics.failure_rate > 75.0 {
            ConnectionState::Failed
        } else {
            ConnectionState::Idle
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionStats {
    pub state: ConnectionState,
    pub metrics: ConnectionMetrics,
    pub active_connections: u32,
}

impl<C, R> MultiplexedConnectionHandler<C, R>
where
    C: Clone + Send + Sync + for<'de> serde::Deserialize<'de> + serde::Serialize + 'static,
    R: Clone + Send + Sync + serde::Serialize + for<'de> serde::Deserialize<'de> + 'static,
{
    pub fn get_stats(&self) -> ConnectionStats {
        ConnectionStats {
            state: self.connection_state(),
            metrics: self.get_metrics(),
            active_connections: self.active_connections.load(Ordering::Acquire),
        }
    }
}

#[cfg(test)]
mod fault_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    struct EchoHandler;

    impl ServerCommandHandler<String, String> for EchoHandler {
        fn handle_command(
            &self,
            command: String,
        ) -> Pin<Box<dyn Future<Output = Result<String, anyhow::Error>> + Send + '_>> {
            Box::pin(async move { Ok(command) })
        }
    }

    #[tokio::test]
    async fn server_handler_rejects_oversized_frame_and_survives_truncated_eof() {
        let timeout_cfg = TimeoutConfig::default();

        // 1. Direct frame-reader checks: oversized length prefix, truncated body, corrupt bincode,
        // and clean EOF at frame boundary.
        let (mut client, server) = tokio::io::duplex(256);
        let (mut reader, _writer) = tokio::io::split(server);
        client.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let mut hdr = [0u8; FRAME_HEADER_SIZE];
        let err = ServerHandler::<String, String>::read_request_from_reader(
            &mut reader,
            &mut hdr,
            &timeout_cfg,
        )
        .await
        .expect_err("oversized length prefix must fail without OOM");
        assert!(err.to_string().contains("Message too large"));

        let (mut client, server) = tokio::io::duplex(256);
        let (mut reader, _writer) = tokio::io::split(server);
        client.write_all(&100u32.to_be_bytes()).await.unwrap();
        client.write_all(b"short").await.unwrap();
        drop(client);
        let err = ServerHandler::<String, String>::read_request_from_reader(
            &mut reader,
            &mut hdr,
            &timeout_cfg,
        )
        .await
        .expect_err("truncated body EOF must fail");
        assert!(err.to_string().contains("Failed to read message body"));

        let (mut client, server) = tokio::io::duplex(256);
        let (mut reader, _writer) = tokio::io::split(server);
        let garbage = b"\xff\xff\xff\xff\xff";
        client
            .write_all(&(garbage.len() as u32).to_be_bytes())
            .await
            .unwrap();
        client.write_all(garbage).await.unwrap();
        let err = ServerHandler::<String, String>::read_request_from_reader(
            &mut reader,
            &mut hdr,
            &timeout_cfg,
        )
        .await
        .expect_err("corrupt bincode payload must fail");
        assert!(err.to_string().contains("Failed to deserialize request"));

        // 2. Full connection loop closes cleanly and resets active_connections to 0 on peer fault.
        for payload in [
            u32::MAX.to_be_bytes().to_vec(),
            [100u32.to_be_bytes().as_slice(), b"short"].concat(),
        ] {
            let (mut client, server) = tokio::io::duplex(256);
            let active = Arc::new(AtomicU32::new(0));
            let active_check = active.clone();
            let rate = Arc::new(RequestRateTracker::default());
            let handler: ServerHandler<String, String> =
                ServerHandler::new(Arc::new(EchoHandler), Arc::new(MetricsTracker::default()));
            let task = tokio::spawn(async move {
                handler
                    .handle_connection(server, active, rate, TimeoutConfig::default())
                    .await
            });
            client.write_all(&payload).await.unwrap();
            drop(client);
            tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .expect("faulted connection must not hang")
                .unwrap()
                .unwrap();
            assert_eq!(
                active_check.load(Ordering::Acquire),
                0,
                "active_connections must return to 0 after faulted connection closes"
            );
        }
    }

    #[tokio::test]
    async fn server_and_client_frame_boundaries_eof_and_health_state_methods() {
        // 1. ServerHandler::read_request_from_reader accepts exact max_message_size_bytes
        // and returns Ok(None) on clean EOF.
        let req = Request {
            request_id: 42,
            command: "hello".to_string(),
        };
        let encoded_req = bincode::serialize(&req).unwrap();
        let exact_cfg = TimeoutConfig {
            max_message_size_bytes: encoded_req.len(),
            ..Default::default()
        };
        let (mut client_io, server_io) = tokio::io::duplex(256);
        let (mut reader, _writer) = tokio::io::split(server_io);
        client_io
            .write_all(&(encoded_req.len() as u32).to_be_bytes())
            .await
            .unwrap();
        client_io.write_all(&encoded_req).await.unwrap();
        drop(client_io);

        let mut hdr = [0u8; FRAME_HEADER_SIZE];
        let got = ServerHandler::<String, String>::read_request_from_reader(
            &mut reader,
            &mut hdr,
            &exact_cfg,
        )
        .await
        .unwrap()
        .expect("exact max size request must be accepted");
        assert_eq!(got.request_id, 42);
        assert_eq!(got.command, "hello");

        let eof = ServerHandler::<String, String>::read_request_from_reader(
            &mut reader,
            &mut hdr,
            &exact_cfg,
        )
        .await
        .unwrap();
        assert!(eof.is_none(), "clean EOF must return Ok(None)");

        // 2. ClientHandler::send_message exact boundary succeeds, > max fails.
        let (_peer, local) = tokio::io::duplex(256);
        let (_r, mut writer) = tokio::io::split(local);
        let send_cfg = TimeoutConfig {
            max_message_size_bytes: 10,
            ..Default::default()
        };
        ClientHandler::<String, String>::send_message(&mut writer, &[1u8; 10], &send_cfg)
            .await
            .unwrap();
        let err = ClientHandler::<String, String>::send_message(&mut writer, &[1u8; 12], &send_cfg)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Message too large before sending"));

        // 3. ClientHandler::handle_read_task accepts exact max size and rejects > max size.
        let resp = Response {
            request_id: 7,
            response: "ok".to_string(),
        };
        let encoded_resp = bincode::serialize(&resp).unwrap();
        for (limit, expect_received) in [
            (encoded_resp.len(), true),
            (encoded_resp.len().saturating_sub(2), false),
        ] {
            let (mut server_io, client_io) = tokio::io::duplex(256);
            let (reader, _w) = tokio::io::split(client_io);
            let pending = Arc::new(DashMap::new());
            let (tx, mut rx) = mpsc::channel(4);
            pending.insert(7u128, (tx, Instant::now()));
            let cfg = TimeoutConfig {
                max_message_size_bytes: limit,
                ..Default::default()
            };
            server_io
                .write_all(&(encoded_resp.len() as u32).to_be_bytes())
                .await
                .unwrap();
            server_io.write_all(&encoded_resp).await.unwrap();
            drop(server_io);

            ClientHandler::<String, String>::handle_read_task(
                reader,
                pending,
                cfg,
                Arc::new(MetricsTracker::new()),
                Arc::new(RequestRateTracker::new()),
            )
            .await
            .unwrap();
            if expect_received {
                assert_eq!(rx.recv().await.as_deref(), Some("ok"));
            } else {
                assert!(rx.recv().await.is_none());
            }
        }

        // 4. Client & MultiplexedConnectionHandler health, in_flight, and connection_state.
        let cfg = TimeoutConfig::default();
        let active = Arc::new(AtomicU32::new(0));
        let (mut handler, client) = create_client_with_wrapper::<String, String>(active, &cfg);
        assert!(handler.is_healthy());
        assert_eq!(handler.connection_state(), ConnectionState::Idle);
        assert!(client.is_connected());
        assert!(client.is_healthy());
        assert_eq!(client.connection_state(), ConnectionState::Idle);
        assert_eq!(client.in_flight(), 0);

        // Extract the receiver from the client handler so we can inspect in_flight mid-request.
        let ConnectionHandler::Client(ref mut ch) = handler.handler else {
            panic!("expected client handler");
        };
        let (req_tx, dummy_rx) = mpsc::channel(4);
        let mut req_rx = std::mem::replace(&mut ch.request_rx, dummy_rx);
        let client = Arc::new(client);
        let client_clone = client.clone();
        let send_task = tokio::spawn(async move {
            let r = client_clone.create_request("ping".to_string());
            client_clone.send_request(r).await
        });
        let (_req, resp_tx) = req_rx.recv().await.unwrap();
        assert_eq!(client.in_flight(), 1);
        resp_tx.send("pong".to_string()).await.unwrap();
        assert_eq!(send_task.await.unwrap().unwrap(), "pong");
        assert_eq!(client.in_flight(), 0);

        // Recording a successful request makes state Active and keeps it healthy.
        handler
            .metrics
            .record_successful_request(std::time::Duration::from_millis(5));
        assert_eq!(handler.connection_state(), ConnectionState::Active);
        assert_eq!(client.connection_state(), ConnectionState::Active);
        assert!(handler.is_healthy());
        assert!(client.is_healthy());

        // Recording failures pushes failure rate >= 50% -> unhealthy while still connected.
        handler.metrics.record_failed_request();
        handler.metrics.record_failed_request();
        assert!(!handler.is_healthy());
        assert!(!client.is_healthy());

        // Dropping the receiver disconnects the client (and restores a healthy metrics tracker
        // on a fresh client to test disconnected + healthy metrics -> !is_healthy and Failed).
        drop(req_rx);
        drop(req_tx);
        let fresh_metrics = Arc::new(MetricsTracker::new());
        let (tx2, rx2) = mpsc::channel::<RequestWithResponse<String, String>>(4);
        let client2 = Client::new(tx2, cfg, fresh_metrics);
        assert!(client2.is_connected());
        assert!(client2.is_healthy());
        drop(rx2);
        assert!(!client2.is_connected());
        assert!(!client2.is_healthy());
        assert_eq!(client2.connection_state(), ConnectionState::Failed);
    }
}
