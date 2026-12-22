//! The channel-config arms of this build, as live handoff sees them.
//!
//! `ChannelConfigArgs` is generated in amzn-nfs-xdr-bindings, so what the client knows of each
//! arm is the [`ChannelArm`] implementation here. Both matches are exhaustive: an arm added to
//! the enum does not compile until it has a name and a classification.

use crate::awsfile_prot::ChannelConfigArgs;
use crate::live_handoff::channel::ChannelArm;

impl ChannelArm for ChannelConfigArgs {
    fn name(&self) -> &'static str {
        match self {
            Self::AWSFILE_READ_BYPASS(_) => "AWSFILE_READ_BYPASS",
            Self::AWSFILE_READ_BYPASS_V2(_) => "AWSFILE_READ_BYPASS_V2",
        }
    }

    fn client_side_survives_handoff(&self) -> bool {
        match self {
            // The read-bypass domain, its S3 client and its cache are client-local.
            Self::AWSFILE_READ_BYPASS_V2(_) => true,
            // Superseded by V2; its client side is not carried.
            Self::AWSFILE_READ_BYPASS(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::awsfile_prot::{AwsFileReadBypassConfigArgs, AwsFileReadBypassConfigArgsV2};
    use crate::live_handoff::channel::first_uncarried_arm;

    fn read_bypass_v2() -> ChannelConfigArgs {
        ChannelConfigArgs::AWSFILE_READ_BYPASS_V2(AwsFileReadBypassConfigArgsV2 {
            enabled: true,
            efs_utils_version: b"3.3.4".to_vec(),
        })
    }

    fn read_bypass_v1() -> ChannelConfigArgs {
        ChannelConfigArgs::AWSFILE_READ_BYPASS(AwsFileReadBypassConfigArgs { enabled: true })
    }

    #[test]
    fn read_bypass_v2_is_carried() {
        assert!(read_bypass_v2().client_side_survives_handoff());
        assert_eq!(read_bypass_v2().name(), "AWSFILE_READ_BYPASS_V2");
    }

    #[test]
    fn read_bypass_v1_is_not_carried() {
        assert!(!read_bypass_v1().client_side_survives_handoff());
        assert_eq!(read_bypass_v1().name(), "AWSFILE_READ_BYPASS");
    }

    #[test]
    fn a_mount_with_read_bypass_v1_is_not_offered() {
        let v1 = read_bypass_v1();
        assert_eq!(first_uncarried_arm(&[read_bypass_v2()]), None);
        assert_eq!(
            first_uncarried_arm(&[read_bypass_v2(), v1.clone()]),
            Some(&v1)
        );
    }
}
