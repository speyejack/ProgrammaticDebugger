use std::mem::offset_of;

use crate::{Result, TraceeHandle};

#[derive(Debug, Clone, Copy)]
pub struct SoftwareBreakpoint {
    pub(crate) id: usize,
    pub is_enabled: bool,
    pub loc: i64,
    pub orig_byte: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct HardwareBreakpoint {
    pub(crate) id: usize,
    pub is_enabled: bool,
    pub loc: i64,
    pub size: HwBreakpointSize,
    pub condition: HwBreakpointCond,
}

impl HardwareBreakpoint {
    pub(crate) fn new(id: usize) -> Self {
        Self {
            id,
            is_enabled: false,
            loc: 0,
            size: Default::default(),
            condition: Default::default(),
        }
    }

    pub fn set_enable(&self, is_enabled: bool) -> HardwareBreakpoint {
        HardwareBreakpoint {
            is_enabled,
            ..*self
        }
    }

    pub fn location(&self, location: i64) -> HardwareBreakpoint {
        HardwareBreakpoint {
            loc: location,
            ..*self
        }
    }

    pub fn size(&self, size: HwBreakpointSize) -> HardwareBreakpoint {
        HardwareBreakpoint { size, ..*self }
    }

    pub fn condition(&self, condition: HwBreakpointCond) -> HardwareBreakpoint {
        HardwareBreakpoint { condition, ..*self }
    }

    pub(crate) fn dx_addr(&self) -> usize {
        let debug_offset = offset_of!(nix::libc::user, u_debugreg);

        debug_offset + self.id * 8
    }

    pub(crate) fn d6_addr() -> usize {
        let debug_offset = offset_of!(nix::libc::user, u_debugreg);
        let d6o = debug_offset + 6 * 8;

        d6o
    }

    pub(crate) fn d7_addr() -> usize {
        let debug_offset = offset_of!(nix::libc::user, u_debugreg);
        let d7o = debug_offset + 7 * 8;

        d7o
    }

    pub(crate) fn d7_set(&self) -> i64 {
        (if self.is_enabled {1} else {0}) << (self.id * 2)  // Enable
            | self.condition.to_binary() << (16 + self.id * 4)
            | self.size.to_binary() << (18 + self.id * 4)
    }

    pub(crate) fn d7_mask(&self) -> i64 {
        Self::d7_mask_for_id(self.id)
    }

    pub(crate) fn d7_mask_for_id(id: usize) -> i64 {
        !(0b11 << (id * 2)  // Enable
            | 0b11 << (16 + id * 4) // Condition
            | 0b11 << (18 + id * 4)) // Size
    }
}

impl HwBreakpointSize {
    pub fn to_binary(&self) -> i64 {
        match self {
            HwBreakpointSize::Bytes1 => 0b00,
            HwBreakpointSize::Bytes2 => 0b01,
            HwBreakpointSize::Bytes4 => 0b11,
            HwBreakpointSize::Bytes8 => 0b10,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub enum HwBreakpointCond {
    #[default]
    Execute,
    Write,
    Access,
}

impl HwBreakpointCond {
    pub fn to_binary(&self) -> i64 {
        match self {
            HwBreakpointCond::Execute => 0b00,
            HwBreakpointCond::Write => 0b01,
            HwBreakpointCond::Access => 0b11,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub enum HwBreakpointSize {
    #[default]
    Bytes1,
    Bytes2,
    Bytes4,
    Bytes8,
}

impl SoftwareBreakpoint {
    pub fn set_enable(&self, is_enabled: bool) -> SoftwareBreakpoint {
        SoftwareBreakpoint {
            is_enabled,
            ..*self
        }
    }

    pub fn location(&self, location: i64) -> SoftwareBreakpoint {
        SoftwareBreakpoint {
            loc: location,
            ..*self
        }
    }

    pub fn original_byte(&self, original_byte: u8) -> SoftwareBreakpoint {
        SoftwareBreakpoint {
            orig_byte: original_byte,
            ..*self
        }
    }

    pub(crate) async fn install(&self, handle: &TraceeHandle) -> Result<()> {
        let orig = handle.read(self.loc as u64).await?;
        let new = (orig & 0xFFFFFFFFFFFFFF00u64 as i64) | 0xcc;
        handle.write(self.loc as u64, new).await?;
        println!("Install Orig: {orig:x}, new: {new:x}");
        Ok(())
    }

    pub(crate) async fn uninstall(&self, handle: &TraceeHandle) -> Result<()> {
        let orig = handle.read(self.loc as u64).await?;
        let new = (orig & 0xFFFFFFFFFFFFFF00u64 as i64) | (self.orig_byte as i64);
        handle.write(self.loc as u64, new).await?;
        println!("Uninstall Orig: {orig:x}, new: {new:x}");
        Ok(())
    }
}
