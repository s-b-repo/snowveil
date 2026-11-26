package main

import (
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

// An answer SDP the broker can hand to a client: a data channel with a
// candidate.
const validAnswerSDP = `{"type":"answer","sdp":"v=0\r\no=- 4358805017720277108 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE data\r\na=msid-semantic: WMS\r\nm=application 56688 DTLS/SCTP 5000\r\nc=IN IP4 0.0.0.0\r\na=candidate:3769337065 1 udp 2122260223 129.97.208.23 56688 typ host generation 0 network-id 1 network-cost 50\r\na=ice-ufrag:aMAZ\r\na=ice-pwd:jcHb08Jjgrazp2dzjdrvPPvV\r\na=ice-options:trickle\r\na=fingerprint:sha-256 C8:88:EE:B9:E7:02:2E:21:37:ED:7A:D1:EB:2B:A3:15:A2:3B:5B:1C:3D:D4:D5:1F:06:CF:52:40:03:F8:DD:66\r\na=setup:actpass\r\na=mid:data\r\na=sctpmap:5000 webrtc-datachannel 1024\r\n"}`

// Same SDP with the candidates removed.
const noCandidateAnswerSDP = `{"type":"answer","sdp":"v=0\r\no=- 4358805017720277108 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE data\r\na=msid-semantic: WMS\r\nm=application 56688 DTLS/SCTP 5000\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:aMAZ\r\na=ice-pwd:jcHb08Jjgrazp2dzjdrvPPvV\r\na=setup:actpass\r\na=mid:data\r\na=sctpmap:5000 webrtc-datachannel 1024\r\n"}`

// A data-less media section: no data channel to carry the tunnel over.
const noDataChannelAnswerSDP = `{"type":"answer","sdp":"v=0\r\no=- 4358805017720277108 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE audio\r\nm=audio 56688 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=candidate:3769337065 1 udp 2122260223 129.97.208.23 56688 typ host generation 0 network-id 1 network-cost 50\r\na=mid:audio\r\na=rtpmap:0 PCMU/8000\r\n"}`

func TestValidateSDP(t *testing.T) {
	Convey("validateSDP", t, func() {
		Convey("accepts an answer with a data channel and a candidate", func() {
			So(validateSDP(validAnswerSDP), ShouldBeNil)
		})
		Convey("rejects an SDP with no ICE candidate", func() {
			So(validateSDP(noCandidateAnswerSDP), ShouldNotBeNil)
		})
		Convey("rejects an SDP with no data channel", func() {
			So(validateSDP(noDataChannelAnswerSDP), ShouldNotBeNil)
		})
		Convey("rejects an SDP that cannot be parsed", func() {
			So(validateSDP("this is not an SDP"), ShouldNotBeNil)
		})
		Convey("rejects an SDP that is not a session description", func() {
			So(validateSDP(`{"type":0}`), ShouldNotBeNil)
		})
	})
}
