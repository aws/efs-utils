//! The channel-config arms whose client side survives a handoff.
//!
//! The server moves the channel config it stored with the client's state; this covers only
//! the client's own side of each arm. A client checks it at incarnation start, after
//! `AWSFILE_CHANNEL_INIT` and before `HELLO(SOURCE)`, and says no HELLO if an arm it negotiated
//! does not survive.
//!
//! What a handoff needs to know of an arm is [`ChannelArm`]. The arms themselves are classified
//! where the build lists them, in `crate::config::channel_arms`.

/// What a handoff needs to know of one channel-config arm.
pub trait ChannelArm {
    /// The name of the arm in log lines.
    fn name(&self) -> &'static str;

    /// Whether the client side of the arm survives a handoff.
    fn client_side_survives_handoff(&self) -> bool;
}

/// The first of the `negotiated` arms (sent in channel init and answered enabled) whose client
/// side does not survive a handoff. `None` means the client may say HELLO.
pub fn first_uncarried_arm<'a, A: ChannelArm + 'a>(
    negotiated: impl IntoIterator<Item = &'a A>,
) -> Option<&'a A> {
    negotiated
        .into_iter()
        .find(|arm| !arm.client_side_survives_handoff())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum Arm {
        Carried,
        Uncarried(u8),
    }

    impl ChannelArm for Arm {
        fn name(&self) -> &'static str {
            match self {
                Self::Carried => "CARRIED",
                Self::Uncarried(_) => "UNCARRIED",
            }
        }

        fn client_side_survives_handoff(&self) -> bool {
            match self {
                Self::Carried => true,
                Self::Uncarried(_) => false,
            }
        }
    }

    #[test]
    fn nothing_negotiated_allows_hello() {
        let none: [Arm; 0] = [];
        assert_eq!(first_uncarried_arm(&none), None);
    }

    #[test]
    fn only_carried_arms_allow_hello() {
        assert_eq!(first_uncarried_arm(&[Arm::Carried, Arm::Carried]), None);
    }

    #[test]
    fn the_first_uncarried_arm_blocks_hello() {
        let negotiated = [Arm::Carried, Arm::Uncarried(1), Arm::Uncarried(2)];
        let blocking = first_uncarried_arm(&negotiated);
        assert_eq!(blocking, Some(&Arm::Uncarried(1)));
        assert_eq!(blocking.map(ChannelArm::name), Some("UNCARRIED"));
    }
}
