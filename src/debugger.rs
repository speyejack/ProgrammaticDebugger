use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use futures::{SinkExt, channel::mpsc};
use nix::{
    libc::user_regs_struct,
    sys::{signal::Signal, wait::WaitStatus},
    unistd::Pid,
};

use crate::{
    Result, Spawner, TraceeHandle,
    breakpoint::{HardwareBreakpoint, SoftwareBreakpoint},
    comms::StopBatch,
    err::{FromMpscSend, FromOneshotSend},
    ptrace_thread::PtraceThread,
};

pub type TaskID = usize;
pub type BreakpointID = usize;

pub struct Debugger {
    handle: Arc<TraceeHandle>,
    recv: mpsc::Receiver<DebuggerMessage>,
    event_recv: mpsc::Receiver<Result<StopBatch>>,

    tstatus: HashMap<TaskID, TaskStatus>,
    next_id: usize,
    exec_state: ExecutionState,
    prestop_state: ExecutionState,

    delayed_msgs: VecDeque<StoppedMessage>,
    on_interrupt: Vec<(TaskID, oneshot::Sender<Result<()>>)>,
    on_step: Vec<(TaskID, oneshot::Sender<()>)>,
    on_continue: Vec<(TaskID, oneshot::Sender<()>)>,
    req_control: VecDeque<(TaskID, oneshot::Sender<()>)>,
    unhandled_event: Option<Signal>,

    hw_bps: [Option<(TaskID, HardwareBreakpoint, mpsc::Sender<user_regs_struct>)>; 4],
    sw_bps: Vec<(
        SoftwareBreakpoint,
        Vec<(TaskID, mpsc::Sender<user_regs_struct>)>,
    )>,
}

#[derive(Debug, Clone, Copy)]
enum TaskStatus {
    Running,
    Waiting,
}

#[derive(Debug, Clone)]
enum ExecutionState {
    Running,
    PendingStop(StopReason),
    Stopped,
}

#[derive(Debug, Clone)]
enum StopReason {
    UserInterrupt,
    MessageProcessing,
    Stepping { restore: Option<BreakpointID> },
}

#[derive(Debug, Clone)]
struct StopEvent {
    interrupt: bool,
    step: bool,
    unhandled_signal: Option<Signal>,

    regs: Option<user_regs_struct>,
    hardware: Option<u8>, // D6
    software: Option<BreakpointID>,
}

pub(crate) enum DebuggerMessage {
    CreateNewTask(oneshot::Sender<TaskID>),
    RemoveTask(TaskID, oneshot::Sender<()>),
    TaskDropped(TaskID),

    Continue(TaskID, oneshot::Sender<()>),
    Step(TaskID, oneshot::Sender<()>),

    Interrupt(TaskID, oneshot::Sender<Result<()>>),
    ReqControl(TaskID, oneshot::Sender<()>),
    CreateSwBreakpoint(
        TaskID,
        oneshot::Sender<Option<(SoftwareBreakpoint, mpsc::Receiver<user_regs_struct>)>>,
    ),
    CreateHwBreakpoint(
        TaskID,
        oneshot::Sender<Option<(HardwareBreakpoint, mpsc::Receiver<user_regs_struct>)>>,
    ),
    StoppedMessage(StoppedMessage),
}

pub(crate) enum StoppedMessage {
    // TODO: Properly implement sw breakpoints
    // multiple breakpoint ids need to associate with a breakpoint.
    // that way breakpoints are independent and ids can just map to the relevent sw breakpoint
    ModifySwBreakpoint(SoftwareBreakpoint, oneshot::Sender<()>),
    DeleteSwBreakpoint(SoftwareBreakpoint, Option<oneshot::Sender<()>>),
    ModifyHwBreakpoint(HardwareBreakpoint, oneshot::Sender<()>),
    DeleteHwBreakpoint(HardwareBreakpoint, Option<oneshot::Sender<()>>),
    GracefulShutdown,
}

impl Debugger {
    pub fn quick_setup(pid: Pid) -> Result<(Self, Spawner, PtraceThread)> {
        let (handle, thread, event_recv) = TraceeHandle::setup_debugger(pid)?;
        let (send, recv) = futures::channel::mpsc::channel(10);
        let handle = Arc::new(handle);

        let spawner = Spawner {
            debug_handle: handle.clone(),
            sender: send.clone(),
        };

        Ok((
            Self {
                handle,
                recv,
                event_recv,
                tstatus: Default::default(),
                next_id: 0,
                on_interrupt: Default::default(),
                on_step: Default::default(),
                on_continue: Default::default(),
                req_control: Default::default(),
                unhandled_event: None,
                hw_bps: [const { None }; 4],
                delayed_msgs: Default::default(),
                exec_state: ExecutionState::Running,
                prestop_state: ExecutionState::Running,
                sw_bps: Default::default(),
            },
            spawner,
            thread,
        ))
    }

    pub async fn event_loop(mut self) {
        loop {
            futures::select! {

                event = self.event_recv.recv() => {
                    if let Ok(Ok(batch)) = event {

                        let e = self.handle_stopping(batch).await;

                        if let Err(e) = e {
                            tracing::warn!("Error in event recv: {e}");
                        }

                    }
                }
                event = self.recv.recv() => {
                    match event {
                        Ok(event) => {
                            let o = self.handle_ext_event(event).await;

                            match o {
                                Ok(false) => break,
                                Err(e) => {
                                    tracing::warn!("Error in ext event: {e}");
                                }
                                _ => {},
                            }

                        },
                        Err(_) => {
                            tracing::info!("Shutting down debugger");
                            break
                        },
                    }
                }
            }
        }
    }

    // This function needs to be refactored to handle each event better, likely queuing them up
    async fn handle_stopping(&mut self, batch: StopBatch) -> Result<()> {
        let prev_state = std::mem::replace(&mut self.exec_state, ExecutionState::Stopped);
        self.prestop_state = prev_state;
        tracing::trace!("Stopping: {:?}", self.prestop_state);

        let event = self.classify_events(&batch, &self.prestop_state).await?;
        self.unhandled_event = event.unhandled_signal;
        tracing::trace!("Handled all wait_pids");

        // Handle uninstall phase of software breakpoint
        if let Some(bp_id) = event.software {
            let mut regs = event.regs.unwrap();
            let target_rip = event.regs.unwrap().rip.saturating_sub(1);
            if let Some((bp, _)) = self.sw_bps.get(bp_id) {
                self.handle
                    .write_vec_memory(target_rip as usize, vec![bp.orig_byte])
                    .await?;
                regs.rip = target_rip;
                self.handle.setregs(regs).await?;
                self.handle.cont(None).await?;
                self.exec_state = ExecutionState::PendingStop(StopReason::Stepping {
                    restore: Some(bp_id),
                });
                // Program is running again, early return
                return Ok(());
            }
        }

        // Handle break phase of software breakpoint
        if let ExecutionState::PendingStop(StopReason::Stepping { restore: Some(x) }) =
            self.exec_state
        {
            if let Some((_bp, tasks)) = self.sw_bps.get_mut(x) {
                let regs = event.regs.unwrap();
                for (task_id, sender) in tasks.iter_mut() {
                    if let Some(task_status) = self.tstatus.get_mut(task_id) {
                        *task_status = TaskStatus::Running;
                        sender
                            .send(regs)
                            .await
                            .with_err("debugger resuming task on sw bp")?;
                    }
                }
            }
        }

        // Handle hardware breakpoint
        if let Some(mut d6) = event.hardware {
            let regs = event.regs.unwrap();
            while d6 > 0 {
                let idx = d6.trailing_zeros() as usize;
                // tracing::trace!("Hw breakpoint {} being triggered", idx);
                // tracing::trace!("Breakpoints: {:?}", self.hw_bps);
                let mut should_delete = false;
                if let Some((task_id, _hw_bk, sender)) = self.hw_bps[idx].as_mut() {
                    if let Some(task_status) = self.tstatus.get_mut(task_id) {
                        *task_status = TaskStatus::Running;
                        sender
                            .send(regs)
                            .await
                            .with_err("debugger resuming task on hw bp")?;
                    } else {
                        tracing::trace!("Handle unlinked breakpoint");
                        should_delete = true;
                    }
                } else {
                    tracing::trace!("Hw breakpoint accessed without being setup");
                    should_delete = true;
                }

                if should_delete {
                    tracing::trace!("Attempting deletion of breakpoint");
                    tracing::trace!("hw_bps: {:?}", self.hw_bps);
                    let e = self.delete_breakpoint(idx).await;
                    if let Err(e) = e {
                        tracing::trace!("Failed to delete breakpoint: {e}");
                    }
                }

                d6 >>= 1;
            }

            let d6o = HardwareBreakpoint::d6_addr();
            self.handle.write_user(d6o, 0x0).await?;
        }
        tracing::trace!("Handled hardware breakpoints");

        while !self.delayed_msgs.is_empty() {
            let msg = self.delayed_msgs.pop_front().unwrap();
            let _ = self.handle_stopped_msg(msg).await;
        }

        if !self.on_interrupt.is_empty() {
            self.send_interrupts().await;
        }
        tracing::trace!("Handled all msgs & interrupts");

        // Handle Stepping
        if event.step {
            self.send_steps().await;
        }
        tracing::trace!("Handled steps");

        self.attempt_resume().await?;
        Ok(())
    }

    async fn classify_events(
        &self,
        batch: &StopBatch,
        prev_state: &ExecutionState,
    ) -> Result<StopEvent> {
        let mut summary = StopEvent {
            interrupt: false,
            step: false,
            unhandled_signal: None,
            regs: None,
            hardware: None,
            software: None,
        };

        let d6o = HardwareBreakpoint::d6_addr();
        let is_interrupt = matches!(
            prev_state,
            ExecutionState::PendingStop(StopReason::UserInterrupt)
        );
        summary.interrupt = is_interrupt;

        let is_stepping = matches!(
            prev_state,
            ExecutionState::PendingStop(StopReason::Stepping { .. })
        );

        for (event, _) in &batch.events {
            match event {
                WaitStatus::PtraceEvent(_pid, nix::sys::signal::Signal::SIGTRAP, _)
                | WaitStatus::Stopped(_pid, nix::sys::signal::Signal::SIGTRAP) => {
                    if is_stepping {
                        summary.step = true;
                        continue;
                    }

                    let regs = self.handle.getregs().await?;
                    let d6 = self.handle.read_user(d6o).await? & 0xF;
                    if d6 > 0 {
                        summary.hardware = Some(d6 as u8);
                    }

                    for (sw_bp, _) in self.sw_bps.iter() {
                        if sw_bp.loc as u64 == regs.rip.saturating_sub(1) {
                            summary.software = Some(sw_bp.id);
                            break;
                        }
                    }
                    summary.regs = Some(regs);
                }

                WaitStatus::PtraceEvent(_pid, sig, _) => {
                    tracing::warn!("Unhandled ptrace event status signal: {sig}");
                    summary.unhandled_signal = Some(*sig);
                }
                WaitStatus::Stopped(_pid, sig) => {
                    tracing::warn!("Unhandled stop event status signal: {sig}");
                    summary.unhandled_signal = Some(*sig);
                }
                status => {
                    let info = self.handle.getsiginfo().await;
                    tracing::warn!("Unhandled event: {status:?} with info {info:?}");
                }
            }
        }

        Ok(summary)
    }

    fn is_stopped(&self) -> bool {
        matches!(self.exec_state, ExecutionState::Stopped)
    }

    fn handle_task_send<T>(
        &mut self,
        res: std::result::Result<(), oneshot::SendError<T>>,
        id: TaskID,
        status: TaskStatus,
    ) {
        match res {
            Ok(_) => {
                self.tstatus.insert(id, status);
            }
            Err(_) => {
                self.tstatus.remove(&id);
            }
        }
    }

    async fn handle_ext_event(&mut self, event: DebuggerMessage) -> Result<bool> {
        // Likely this will be called during handling of running until waitpid & during waiting for tasks, continue & step shouldnt happen during waitpid/running.
        // during running.

        match event {
            DebuggerMessage::CreateNewTask(sender) => {
                tracing::debug!("Debugger created task");
                let id = self.next_id;
                self.next_id += 1;

                self.handle_task_send(sender.send(id), id, TaskStatus::Running);
                return Ok(true);
            }
            DebuggerMessage::RemoveTask(id, sender) => {
                tracing::debug!("Debugger removing task");

                self.tstatus.remove(&id);
                let _ = sender.send(());
            }
            DebuggerMessage::TaskDropped(id) => {
                tracing::debug!("Debugger dropping task");

                self.tstatus.remove(&id);
                let _ = self.attempt_resume().await;
            }
            DebuggerMessage::Continue(id, sender) => {
                tracing::trace!("Debugger got {id} wants continue");
                self.on_continue.push((id, sender));
                self.tstatus.insert(id, TaskStatus::Waiting);
            }
            // DebuggerMessage::TaskWaiting(id) => {
            //     self.tstatus.insert(id, TaskStatus::Waiting);
            // }
            DebuggerMessage::Step(id, sender) => {
                tracing::trace!("Debugger got {id} wants step");
                self.on_step.push((id, sender));
                self.tstatus.insert(id, TaskStatus::Waiting);
            }
            DebuggerMessage::Interrupt(id, sender) => {
                tracing::debug!("Debugger got {id} wants interrupt");
                if !self.is_stopped() {
                    tracing::debug!("Debugger sending interrupt");

                    self.handle.send_interrupt().await?
                }

                self.tstatus.insert(id, TaskStatus::Waiting);
                self.on_interrupt.push((id, sender));

                return Ok(true);
            }
            DebuggerMessage::ReqControl(id, sender) => {
                tracing::debug!("Task {id} requested control from debugger");
                self.req_control.push_back((id, sender));
                self.tstatus.insert(id, TaskStatus::Waiting);
            }
            DebuggerMessage::CreateHwBreakpoint(task_id, sender) => {
                tracing::debug!("Debugger got {task_id} created hw breakpoint");
                let idx = self.hw_bps.iter().position(|v| v.is_none());
                if let Some(idx) = idx {
                    let bk = HardwareBreakpoint::new(idx);
                    let (esend, erecv) = mpsc::channel(10);
                    self.hw_bps[idx] = Some((task_id, bk, esend));
                    sender
                        .send(Some((bk, erecv)))
                        .with_err("debugger create hw bp reply")?;
                } else {
                    sender.send(None).with_err("debugger create hw bp reply")?
                }
            }
            DebuggerMessage::CreateSwBreakpoint(task_id, sender) => {
                let (esend, erecv) = mpsc::channel(10);
                let bk = SoftwareBreakpoint {
                    is_enabled: false,
                    loc: 0,
                    id: self.sw_bps.len(),
                    orig_byte: 0x00,
                };

                self.sw_bps.push((bk, vec![(task_id, esend)]));
                sender
                    .send(Some((bk, erecv)))
                    .with_err("debugger create hw bp reply")?;
            }
            DebuggerMessage::StoppedMessage(stopped_message) => {
                if self.is_stopped() {
                    return self.handle_stopped_msg(stopped_message).await;
                } else {
                    self.delayed_msgs.push_back(stopped_message);
                    self.handle.send_interrupt().await?;
                }
            }
        }

        self.attempt_resume().await?;
        Ok(true)
    }

    async fn handle_stopped_msg(&mut self, msg: StoppedMessage) -> Result<bool> {
        match msg {
            StoppedMessage::ModifyHwBreakpoint(hw_bk, sender) => {
                tracing::debug!("Debugger modified hw breakpoint");
                let mut d7 = self.handle.read_user(HardwareBreakpoint::d7_addr()).await?;
                // There may be a race condition if the program is still running or struct is run in
                // concurrently

                let mut local_bk = self.hw_bps[hw_bk.id]
                    .take()
                    .expect("Modified unset breakpoint");

                d7 &= hw_bk.d7_mask();
                d7 |= hw_bk.d7_set();
                let _ = self
                    .handle
                    .write_user(HardwareBreakpoint::d7_addr(), d7)
                    .await;
                let _ = self.handle.write_user(hw_bk.dx_addr(), hw_bk.loc).await;

                local_bk.1 = hw_bk;
                let _ = self.hw_bps[hw_bk.id].insert(local_bk);

                let _ = sender.send(()).with_err("debugger modify hw bp reply");
            }
            StoppedMessage::DeleteHwBreakpoint(hw_bk, sender) => {
                tracing::debug!("Debugger deleting hw breakpoint");

                let e = self.delete_breakpoint(hw_bk.id).await;
                if let Err(e) = e {
                    tracing::debug!("Debugger failed to write d7: {e}");
                }
                tracing::debug!("Debugger deleted hw breakpoint");
                sender.map(|s| s.send(()));
            }
            StoppedMessage::ModifySwBreakpoint(sw_bk, sender) => {
                for (old_bp, _) in self.sw_bps.iter_mut() {
                    if sw_bk.id == old_bp.id {
                        if old_bp.is_enabled {
                            let _ = self
                                .handle
                                .write_vec_memory(old_bp.loc as usize, vec![old_bp.orig_byte])
                                .await;
                        }

                        if sw_bk.is_enabled {
                            let _ = self
                                .handle
                                .write_vec_memory(sw_bk.loc as usize, vec![sw_bk.orig_byte])
                                .await;
                        }
                        *old_bp = sw_bk;
                        break;
                    }
                }
                let _ = sender.send(()).with_err("debugger modify sw bp reply");
            }
            StoppedMessage::DeleteSwBreakpoint(sw_bk, sender) => {
                // TODO: Improve deletion to allow for deallocation
                for (old_bp, _) in self.sw_bps.iter_mut() {
                    if sw_bk.id == old_bp.id {
                        let _ = self
                            .handle
                            .write_vec_memory(old_bp.loc as usize, vec![old_bp.orig_byte])
                            .await;
                        old_bp.is_enabled = false;

                        break;
                    }
                }
                tracing::debug!("Debugger deleted sw breakpoint");
                sender.map(|s| s.send(()));
            }
            StoppedMessage::GracefulShutdown => {
                if !self.is_stopped() {
                    tracing::warn!("Tried shutdown debugger while running");
                    return Ok(true);
                }

                for maybe_hwbp in self.hw_bps.iter_mut() {
                    if let Some((_task_id, bp, _sender)) = maybe_hwbp.take() {
                        let _ = self.handle.write_user(bp.dx_addr(), 0).await;
                    }
                }

                let _ = self
                    .handle
                    .write_user(HardwareBreakpoint::d7_addr(), 0)
                    .await;

                for (swbp, _) in self.sw_bps.iter() {
                    if swbp.is_enabled {
                        let _ = self
                            .handle
                            .write_vec_memory(swbp.loc as usize, vec![swbp.orig_byte]);
                    }
                }
                let _ = self.handle.cont(None).await;
                tracing::info!("Debugger shutting down");
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn attempt_resume(&mut self) -> Result<()> {
        if !self.is_stopped() {
            return Ok(());
        }

        // Handle any pending interrupts
        if !self.on_interrupt.is_empty() {
            self.send_interrupts().await;
            tracing::trace!("Handled interrupts");
            return Ok(());
        }

        // Prevent resuming if any tasks not waiting
        if self
            .tstatus
            .iter()
            .any(|(_, s)| !matches!(s, TaskStatus::Waiting))
        {
            tracing::trace!("Cannot resume, waiting on tasks: {:?}", self.tstatus);
            return Ok(());
        }

        // Handle any special control requests one at a time
        if !self.req_control.is_empty() {
            let (id, sender) = self.req_control.pop_front().unwrap();

            match sender.send(()) {
                Ok(_) => {
                    self.tstatus.insert(id, TaskStatus::Running);
                }
                Err(_) => {
                    self.tstatus.remove(&id);
                }
            }
            self.tstatus.insert(id, TaskStatus::Running);
            return Ok(());
        }

        // Handle reinstalling sw bp
        if let ExecutionState::PendingStop(StopReason::Stepping {
            restore: Some(bp_id),
        }) = self.prestop_state
        {
            if let Some((bp, _)) = self.sw_bps.get(bp_id) {
                if bp.is_enabled {
                    self.handle
                        .write_vec_memory(bp.loc as usize, vec![0xcc])
                        .await?;
                }
            }
        }

        // Handle any step requests
        if !self.on_step.is_empty() {
            let sig = self.unhandled_event.take();
            self.handle.step(sig).await?;
            // Step requests handled after step
            self.exec_state = ExecutionState::PendingStop(StopReason::Stepping { restore: None });
            tracing::trace!("Resuming step");
            return Ok(());
        }

        // Handle any continue requests
        tracing::trace!("Resuming cont");
        let sig = self.unhandled_event.take();
        self.handle.cont(sig).await?;
        self.exec_state = ExecutionState::Running;
        self.send_continues().await;
        Ok(())
    }

    async fn delete_breakpoint(&mut self, idx: usize) -> Result<()> {
        let _ = self.hw_bps[idx].take();

        let hw_bk = HardwareBreakpoint::new(idx).set_enable(false);
        let mut d7 = self.handle.read_user(HardwareBreakpoint::d7_addr()).await?;

        d7 &= hw_bk.d7_mask();
        let _ = self
            .handle
            .write_user(HardwareBreakpoint::d7_addr(), d7)
            .await?;
        Ok(())
    }

    async fn send_interrupts(&mut self) {
        let on_interrupt = std::mem::replace(&mut self.on_interrupt, Vec::new());
        for (id, sender) in on_interrupt {
            match sender.send(Ok(())) {
                Ok(_) => {
                    self.tstatus.insert(id, TaskStatus::Running);
                }
                Err(_) => {
                    self.tstatus.remove(&id);
                }
            }
        }
    }

    async fn send_continues(&mut self) {
        let on_continue = std::mem::replace(&mut self.on_continue, Vec::new());
        for (id, sender) in on_continue {
            // May need to want to track this
            // self.tstatus.insert(id, TaskStatus::Running);
            let o = sender.send(());
            if let Err(_) = o {
                self.tstatus.remove(&id);
            }
        }
    }

    async fn send_steps(&mut self) {
        let on_step = std::mem::replace(&mut self.on_step, Vec::new());
        for (id, sender) in on_step {
            match sender.send(()) {
                Ok(_) => {
                    self.tstatus.insert(id, TaskStatus::Running);
                }
                Err(_) => {
                    self.tstatus.remove(&id);
                }
            }
        }
    }
}
