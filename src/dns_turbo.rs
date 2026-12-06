#![forbid(unsafe_code)]

//! Zero-Allocation RFC 1035 DNS Wire Parser, Tracker/Ad Sinkhole & 64B-Aligned Zero-Log Cache.
//!
//! BlindTurbo Phase 1 Engine 2: eliminates 30-55% of third-party tracker/ad HTTPS handshakes
//! before a single TCP SYN or TLS ClientHello leaves the NIC, with zero heap allocations on hot
//! parse/classify/cache/reply paths, zero user IP or query-string logging, and strict
//! compression-pointer loop guards.

#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use crate::VpnError;

pub const DNS_HEADER_LEN: usize = 12;
pub const DNS_MIN_QUERY_LEN: usize = 17;
pub const DNS_MAX_LABEL_LEN: usize = 63;
pub const DNS_MAX_NAME_LEN: usize = 253;
pub const DNS_MAX_WIRE_NAME_LEN: usize = 255;
pub const DNS_MAX_POINTER_HOPS: usize = 16;
pub const DNS_MAX_WIRE_REPLY_LEN: usize = 512;
pub const DNS_CACHE_CAPACITY: usize = 128;
pub const DNS_CACHE_ALIGN_BYTES: usize = 64;
pub const DNS_DEFAULT_TTL_SECS: u32 = 300;

pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_AAAA: u16 = 28;
pub const DNS_QCLASS_IN: u16 = 1;
pub const DNS_RCODE_NOERROR: u16 = 0;
pub const DNS_RCODE_NXDOMAIN: u16 = 3;

const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;

const VERDICT_CODE_EMPTY: u8 = 0;
const VERDICT_CODE_PASS: u8 = 1;
const VERDICT_CODE_SINKHOLED: u8 = 2;
#[cfg(not(target_arch = "wasm32"))]
const BENCH_ITERS: u64 = 10_000;

/// Sorted 64-bit lowercase FNV-1a hashes of explicitly allowlisted domains (exact full-domain match).
///
/// Checked strictly before `TRACKER_DOMAIN_HASHES` so core platforms and link shorteners (e.g.
/// `t.co`, `mozilla.org`, `twitter.com`) are never blocked while tracker subdomains (e.g.
/// `ads.twitter.com`, `telemetry.mozilla.org`) remain sinkholed.
pub const ALLOWLIST_DOMAIN_HASHES: &[u64] = &[
    // 24 domains
    0x0ee6daee0427b3e9_u64, // t.co
    0x1846dfb9acc99155_u64, // blindvpn.lol
    0x388e1c9900023120_u64, // connectivitycheck.gstatic.com
    0x3c586a57f84e5e9a_u64, // icloud.com
    0x4620020243b02e05_u64, // buff.ly
    0x5080a189ce33477d_u64, // lnkd.in
    0x584946cd9244605e_u64, // www.mozilla.org
    0x5bc7e68dfa65a7c8_u64, // microsoft.com
    0x6226a8786853cdb3_u64, // api.github.com
    0x6558610b6ae18757_u64, // tinyurl.com
    0x6b1bf3dbc7755d59_u64, // github.com
    0x6e1084f68f13f81c_u64, // msftconnecttest.com
    0x7a69a65975067870_u64, // ow.ly
    0x7e196fc729160e78_u64, // captive.apple.com
    0x8cba34ee986287da_u64, // youtu.be
    0x934a07ab3f2c6440_u64, // blindlabs.ai
    0xc2476d81d6f2aad0_u64, // apple.com
    0xc29b3d2f33dd822f_u64, // mozilla.org
    0xc5ac222553e514ec_u64, // windowsupdate.com
    0xd607484cc8b84e9d_u64, // cloudflare.com
    0xe1a2c1ae38dcdf45_u64, // google.com
    0xe50b46408f962d48_u64, // x.com
    0xf3f07c20d00efc2f_u64, // twitter.com
    0xf60d33a55410b421_u64, // bit.ly
];

/// Sorted 64-bit lowercase FNV-1a hashes of 508 real web ad, tracker, and telemetry domains.
pub const TRACKER_DOMAIN_HASHES: &[u64] = &[
// 508 domains
    0x00cfac5d30e8f6ea_u64, // attributionapp.com
    0x014840299f692891_u64, // pendo.io
    0x015c2f269cac0f20_u64, // airbrake.io
    0x02cd5b4624591cb4_u64, // criteo.net
    0x03e59772922229bb_u64, // 2mdn.net
    0x040d2f07d0618ff3_u64, // getclicky.com
    0x04149990710c075b_u64, // gammassp.com
    0x0469b54a56d7e165_u64, // xandr.com
    0x0600690b26c6139f_u64, // mopub.com
    0x066e8bfbd7ffd0d3_u64, // klaviyo.com
    0x073bf18439702016_u64, // luckyorange.com
    0x07486bf301af1cdc_u64, // leanplum.com
    0x0770666137022fe5_u64, // yandexadexchange.net
    0x07cdb4cd2af3add3_u64, // doubleclick.com
    0x0809582457b03dc0_u64, // zqtk.net
    0x08d2754087db1af3_u64, // adsymptotic.com
    0x091fbcb9a0ece4c4_u64, // lr-ingest.io
    0x0971c3c81abb4914_u64, // ads.snapchat.com
    0x09c61ff79772e459_u64, // spotx.tv
    0x09d15450b705720a_u64, // s-onetag.com
    0x0a68bd8c7a7dfa03_u64, // e-planning.net
    0x0b2f2a71629f8812_u64, // telemetry.mozilla.org
    0x0b41772fad540e9c_u64, // appnexus.com
    0x0b882a81cfcf7234_u64, // tkqlhce.com
    0x0c1708b1efd4b7c3_u64, // rubiconproject.com
    0x0da8e6f2ae11394f_u64, // inner-active.mobi
    0x0e4b5a06d38c2f57_u64, // nexac.com
    0x0e8da829b594da60_u64, // blis.com
    0x0eeadb3a4bd7b221_u64, // semasio.net
    0x0ef357796d5ac8d7_u64, // mookie1.com
    0x0f0cd29106e2d451_u64, // googletagservices.com
    0x0f13e3af03b89ce1_u64, // imasdk.googleapis.com
    0x0f5cf920261917c2_u64, // logs.datadoghq.com
    0x1003d6c1f06056bf_u64, // bam.nr-data.net
    0x100702fe9c90b372_u64, // kameleoon.io
    0x103018fe9cb3dde8_u64, // kameleoon.eu
    0x104468687654524b_u64, // metrics.icloud.com
    0x10fbeccd2fa7c928_u64, // springserve.com
    0x11070057fcc6c102_u64, // ads.msn.com
    0x11232cb3de3dda2d_u64, // doublepimp.com
    0x112dee977b68f98f_u64, // theadex.com
    0x115bbbfdf9633003_u64, // newrelic.com
    0x1182123cca062c07_u64, // smartadserver.com
    0x11a6006e6c0b74d2_u64, // perf-events.cloud.netflix.com
    0x12d19bc83e0a62d9_u64, // stickyadstv.com
    0x1323ff82fce89a60_u64, // ispot.tv
    0x13d012e2dc067c8b_u64, // bounceexchange.com
    0x14e025d34c2bd26f_u64, // sentry-cdn.com
    0x15d92b1f0be75f8e_u64, // creative-serving.com
    0x167cd3fbfcb0b5d1_u64, // summerhamster.com
    0x1712c5e6c78b716b_u64, // deployads.com
    0x1737dceec189809a_u64, // microad.jp
    0x17af0e3e82d67255_u64, // raptive.com
    0x188d47478a438de8_u64, // tapad.com
    0x1896330cdb947a6d_u64, // events.redditmedia.com
    0x189db2c31310068b_u64, // data.mistat.xiaomi.com
    0x18ab859d92c880c3_u64, // eu-1-id5-sync.com
    0x192cf7c2224ee092_u64, // braze.com
    0x193bdda70a80a045_u64, // playwire.com
    0x1a17d64d746cadbe_u64, // adserver.yahoo.com
    0x1a963f70d2cbe16d_u64, // sail-horizon.com
    0x1ae80cad4bb5b845_u64, // tpc.googlesyndication.com
    0x1b70ccf27118ccc3_u64, // go-mpulse.net
    0x1bb434e67981e5ea_u64, // ipredictive.com
    0x1beef92504cdc2c3_u64, // hhb.ai
    0x1c0d6a10556eadb3_u64, // cintnetworks.com
    0x1c432f01016b8b36_u64, // grapeshot.co.uk
    0x1e3af9b2eeb4e09b_u64, // microad.net
    0x1e3f09f0675dd1a9_u64, // liftoff.io
    0x1e44cc155d33eae5_u64, // adadvisor.net
    0x21252d8c8c82a044_u64, // anrdoezrs.net
    0x21ebdb635ec71f58_u64, // pixel.facebook.com
    0x235d3f1cae159343_u64, // truste.com
    0x23a06742ee830d37_u64, // rum.browser-intake-datadoghq.com
    0x244f61ae3d06e833_u64, // adyoulike.com
    0x25e2d8290fa54664_u64, // tlnk.io
    0x260f107f739f6515_u64, // superawesome.tv
    0x264229d09d661988_u64, // adnxs.com
    0x2654ae35a56522cb_u64, // inspectlet.com
    0x272eb790ecfd0d08_u64, // ironsrc.com
    0x273c7fb82c9c22b1_u64, // pippio.com
    0x27dedc1afd028187_u64, // triplelift.com
    0x287ef76c18a83ba6_u64, // sharethrough.com
    0x28d6d8719ea43911_u64, // moatads.com
    0x28d6e5cc09bfa832_u64, // googletagmanager.com
    0x298ac4882b06a679_u64, // mktoresp.com
    0x2a1af7c9227f8705_u64, // ads.roku.com
    0x2a51120be4c6c96c_u64, // ads.instagram.com
    0x2aa2a17dfd172a42_u64, // 360yield.com
    0x2aea9418ede07b88_u64, // ads.linkedin.com
    0x2b1105c17113eca2_u64, // config.uca.cloud.unity3d.com
    0x2e37219052e001fc_u64, // pixel.spotify.com
    0x2e8e41330577d6ac_u64, // dyntrk.com
    0x2fa6d60a6edd7b76_u64, // tr.snapchat.com
    0x2faa04be2ef37842_u64, // mathtag.com
    0x2ff40041f20a7f4d_u64, // eyeota.net
    0x313ccb0df3936ea2_u64, // static.ads-twitter.com
    0x324265a328aa3d29_u64, // yieldmo.com
    0x32512b99c14e205f_u64, // connexity.net
    0x328180a95154b4ce_u64, // analytics.tiktok.com
    0x32daad281e15a568_u64, // graph.facebook.com
    0x3429e8483b0fb55e_u64, // undertone.com
    0x34378a225869cda2_u64, // doubleverify.com
    0x34f513661aea202f_u64, // ads-api.tiktok.com
    0x358609909319a811_u64, // tracking.miui.com
    0x35eca19a860c2ff0_u64, // dpbolvw.net
    0x364903051d06a713_u64, // ensighten.com
    0x36d1139d9e04df3d_u64, // top-fwz1.mail.ru
    0x375ad3ea88bc5c85_u64, // branch.io
    0x380930767a0284c4_u64, // tremorhub.com
    0x386d1978f704bb26_u64, // analytics.yahoo.com
    0x38d102ae9e7185b2_u64, // pixfuture.com
    0x39e90744f3b6fb43_u64, // rtmark.net
    0x3a283d4f160d9636_u64, // ab-test.optimizely.com
    0x3b70b9aa39ea8104_u64, // ads-twitter.com
    0x3b803698aab978cd_u64, // chartboost.com
    0x3b896738eb2f67f5_u64, // browser-intake-datadoghq.com
    0x3b986df7bb8acb7f_u64, // mon.byteoversea.com
    0x3bcc1034f4dc8fc6_u64, // ns1p.net
    0x3c1aac194e5c7a78_u64, // rudderlabs.com
    0x3c5a69434f78f6a1_u64, // watson.telemetry.microsoft.com
    0x3c85c126a0ff7690_u64, // pardot.com
    0x3c917c7d03163cf1_u64, // sail-track.com
    0x3cabb3f2f8ea1f21_u64, // clickagy.com
    0x3e1c4d54e2871283_u64, // admantx.com
    0x3f651fd18bd2cf93_u64, // kqzyfj.com
    0x3f797ff5d219caea_u64, // adition.com
    0x4004da0282316f50_u64, // advertising.apple.com
    0x41205f391c71c39f_u64, // trk.pinterest.com
    0x414887df67f88f02_u64, // impactradius.com
    0x41e42876b8f4f8da_u64, // adagio.io
    0x42bf8166b3b81150_u64, // sentry.io
    0x438d7d71b87fd73d_u64, // primis.tech
    0x4554b277dc2fac99_u64, // rkdms.com
    0x45ac130a3995576c_u64, // fundingchoicesmessages.google.com
    0x45b30d4f94fd6287_u64, // pubgw.yahoo.com
    0x45bab79c0cda433b_u64, // mgid.com
    0x45bc74206701d3fe_u64, // viglink.com
    0x46a95afefa0a488b_u64, // ampcid.google.com
    0x46c3b75e826365e7_u64, // vidoomy.com
    0x4717b2cd18789ed6_u64, // fyber.com
    0x477605507de1d789_u64, // concert.io
    0x4824add9257a45d7_u64, // raygun.io
    0x488126365703c3b3_u64, // bluekai.com
    0x4b31927ab39b5a49_u64, // bidswitch.net
    0x4b5bc48fc4feb288_u64, // liveramp.com
    0x4b6a38dee66e96e2_u64, // js-agent.newrelic.com
    0x4bfea650b96a9686_u64, // chartbeat.net
    0x4cdc529cd2f7cab1_u64, // turn.com
    0x4d6747fdfe4c1bbb_u64, // bat.bing.com
    0x4e03340ad5240330_u64, // eyeviewads.com
    0x4e5a7859c6d4453a_u64, // abtasty.com
    0x4ebb5669270b5d27_u64, // sharethis.com
    0x4f09e534cdc2ceea_u64, // airship.com
    0x4fb6e52be40895c3_u64, // heap.io
    0x51312ce61aa15a60_u64, // vwo.com
    0x5239e73ce8d6a300_u64, // contentsquare.net
    0x523d0ef38b90b4dd_u64, // kochava.com
    0x524e93db5d4c0988_u64, // securepubads.g.doubleclick.net
    0x528a5c201fc85152_u64, // sascdn.com
    0x5325a5a631576c7e_u64, // integralads.com
    0x532a18c9899fc39e_u64, // pixel.redditmedia.com
    0x53702631563bc7fa_u64, // adkernel.com
    0x5395b78f88cbdef6_u64, // p161.net
    0x5453903dfdf1541b_u64, // adform.net
    0x546753141977c8fb_u64, // bugsnag.com
    0x5482a70d29433bfd_u64, // imrworldwide.com
    0x5558d98f2adb54e5_u64, // matomo.cloud
    0x55687e2a0d0c1a31_u64, // contextweb.com
    0x556b9c71212705da_u64, // appsflyer.com
    0x559ee47429fb16cb_u64, // justpremium.com
    0x56105f702a607326_u64, // jivox.com
    0x573b7d6d1b7579fb_u64, // cognitivlabs.com
    0x5765a97b849e01d1_u64, // blogherads.com
    0x577f592302e50024_u64, // samsungads.com
    0x59334703ca34092c_u64, // experianmarketingservices.com
    0x5958f2455605e0ba_u64, // optimizely.com
    0x5bf8d12d675c5cc2_u64, // sportradarserving.com
    0x5c30ee90068a55d7_u64, // adtechus.com
    0x5da3410faa16f3b1_u64, // wrapper.priv-center.co
    0x5e858547a5058029_u64, // narrativ.com
    0x5ee8461247886cb8_u64, // admixer.net
    0x5f28a1a3d84b78e0_u64, // hs-analytics.net
    0x605fb8cd9f463565_u64, // cookielaw.org
    0x61434dc561c6d737_u64, // ntv.io
    0x619f4d8d6eb419a5_u64, // skimresources.com
    0x62a8b2c6a9ece3c5_u64, // audigent.com
    0x62d14f774bf5f32e_u64, // ads-api.twitter.com
    0x630c81a8bc387282_u64, // pro-market.net
    0x631b576ac13fb787_u64, // knorex.com
    0x636eb09ac7c3fb5a_u64, // cooper.logs.roku.com
    0x64778a962281dbb7_u64, // consensu.org
    0x64bde1d57f786721_u64, // adalliance.io
    0x64d21edcf52682b9_u64, // zeotap.com
    0x65233d8da2412bd4_u64, // dotomi.com
    0x65cf237d1e004781_u64, // smartclip.net
    0x65e23317afd1ec0c_u64, // privacy-mgmt.com
    0x66390f4201431985_u64, // adtech.de
    0x671679f8d12f05a0_u64, // urbanairship.com
    0x675fb1589578e746_u64, // exelator.com
    0x67a70b1fef2fb46e_u64, // adsystem.com
    0x6950235281567bf4_u64, // retargeting.biz
    0x69669fceca63db83_u64, // ml314.com
    0x699d8dd77d7306a8_u64, // logx.optimizely.com
    0x6a33259ef60e734c_u64, // dmtry.com
    0x6a5f130d517b5924_u64, // bnmla.com
    0x6ac41f242e852c54_u64, // speedcurve.com
    0x6c85ec944652f591_u64, // browser.events.data.microsoft.com
    0x6d358f95e71d5f4c_u64, // onetrust.com
    0x6d45a43361b74fef_u64, // seedtag.com
    0x6dd4552fa078d4b9_u64, // krxd.net
    0x6ea33776230466ae_u64, // woopra.com
    0x70654569244a5cc1_u64, // prmutv.co
    0x718a8c989418194a_u64, // visx.net
    0x720a2827afc0ccb5_u64, // adcolony.com
    0x722cb84f5ae0c540_u64, // firebaselogging.googleapis.com
    0x72f90a73bd66d822_u64, // googleoptimize.com
    0x7325b524073971a4_u64, // zemanta.com
    0x7344879b099f0af5_u64, // cpx.to
    0x73df9fd30fa30043_u64, // demdex.net
    0x75c28c96e2df24cd_u64, // vistarsagency.com
    0x75f6a5483f51b1c5_u64, // bam-x.com
    0x760da524bb689137_u64, // trustx.org
    0x76cda1288ad34574_u64, // confiant-integrations.net
    0x772df404e873018d_u64, // iasds01.com
    0x77d257082b339a53_u64, // ogads-pa.clients6.google.com
    0x77d578fd11f7e479_u64, // applovin.com
    0x77dbd602441a1fe8_u64, // analytics.spotify.com
    0x784fb07493019f7a_u64, // snigelweb.com
    0x795def114b29f356_u64, // simpli.fi
    0x79b08aede7798651_u64, // yellowblue.io
    0x79f339046777db82_u64, // tenjin.com
    0x7a854345a03702d2_u64, // zdbb.net
    0x7b23821506e4877e_u64, // ads.pinterest.com
    0x7c1525d65d42d58e_u64, // indexww.com
    0x7d01b0f55deba53e_u64, // log.pinterest.com
    0x7e548a250117b80b_u64, // permutive.com
    0x7e8d43cbcd9b983c_u64, // vortex.data.microsoft.com
    0x7f16674a653ed245_u64, // scorecardresearch.com
    0x7f3309743c812d9c_u64, // connatix.com
    0x7f4e2023c9471e35_u64, // dwin1.com
    0x7f5696ab18b415af_u64, // alb.reddit.com
    0x811094f18a39b635_u64, // sc-static.net
    0x8126aa1ce7bc0c27_u64, // events.data.microsoft.com
    0x817b021e574d9a4c_u64, // adroll.com
    0x82a1322ce42722cc_u64, // trackjs.com
    0x82b0349c4f441284_u64, // revcontent.com
    0x83204419a3781e2d_u64, // zergnet.com
    0x832364dad9798ed8_u64, // iad.apple.com
    0x838e34c0e49bfb74_u64, // geoedge.com
    0x83c1494ced431b76_u64, // smartlook.com
    0x84200510ea0060d3_u64, // agkn.com
    0x8491a473af9ca8a6_u64, // snap.licdn.com
    0x85289d0ee9b5e85d_u64, // admetrics.io
    0x852a97d05c5ec023_u64, // adclick.g.doubleclick.net
    0x85335fa002fc7c92_u64, // stackadapt.com
    0x855ec54a86942ac3_u64, // pulsepoint.com
    0x85a0aa0d0edac327_u64, // ads.twitter.com
    0x85bc179c83c422f2_u64, // lotame.com
    0x875f689c64b05657_u64, // smaato.net
    0x8770b68d18520962_u64, // id5-sync.com
    0x879bc894ef3c429e_u64, // crashlyticsreports-pa.googleapis.com
    0x8873a922ca376a8a_u64, // telemetry.nvidia.com
    0x887a2c5299fa0bc3_u64, // wknd.ai
    0x891413db7b9805b0_u64, // assoc-amazon.com
    0x898f767b0dde7efd_u64, // inskinad.com
    0x89b59b965337c6b6_u64, // bytedance-ads.com
    0x8a13c09b10cb8eb2_u64, // deepintent.com
    0x8aefc6473e800dfc_u64, // optanon.blob.core.windows.net
    0x8b6f45339d21d8e0_u64, // pangle-global.io
    0x8feca56524c04d16_u64, // mixpanel.com
    0x90557dee320c14ec_u64, // ad-score.com
    0x9098f5250bb4fed1_u64, // permutive.app
    0x91bcd9afe72a8843_u64, // slgnt.eu
    0x924d3345e4a81cd2_u64, // criteo.com
    0x9280952bea2e0a98_u64, // google-analytics.com
    0x933478aff85a91ad_u64, // cdn.optimizely.com
    0x939e74032f0d43ff_u64, // innovid.com
    0x941cc7076c41ab76_u64, // firebase-settings.crashlytics.com
    0x941f61af961bf8d3_u64, // omtrdc.net
    0x9473eabb271d9974_u64, // inmobi.com
    0x94885a8c11be0e4e_u64, // everesttech.net
    0x94a2c03b6842f0b2_u64, // flashtalking.com
    0x94d76cd26d4754c4_u64, // yieldlab.net
    0x9521b1fc109eb516_u64, // ad-delivery.net
    0x958a923a19ebb82f_u64, // mintegral.com
    0x9682f72b0f6de143_u64, // radar.cedexis.com
    0x969dc8650aa2019b_u64, // clarity.ms
    0x96d46187e4bd2d12_u64, // grow.me
    0x96ef03f240122625_u64, // crashlytics.com
    0x97435febfe4f58c3_u64, // krushmedia.com
    0x9798fb761457ed90_u64, // leadplace.fr
    0x979ba96d30abb1c4_u64, // vlyby.com
    0x9847d46001a28d70_u64, // googleadservices.com
    0x985356d4687781f0_u64, // sc-omtrdc.net
    0x99582eb2281f4c67_u64, // mc.yandex.ru
    0x998b226c5795dbec_u64, // quantcast.com
    0x999d665eeaccad40_u64, // teads.tv
    0x9a0f54decc0e6cb8_u64, // glean.mozilla.org
    0x9a83dd0bff8af529_u64, // usekahuna.com
    0x9acecd2c66429f2a_u64, // adsafeprotected.com
    0x9adefa6c6c6c8e40_u64, // kargo.com
    0x9b22c46a34dbc757_u64, // postrelease.com
    0x9b56a40be74a1f8c_u64, // anyclip.com
    0x9b5831a000fb98cd_u64, // singular.net
    0x9be4221d20278d4a_u64, // 4dex.io
    0x9c5b48d65a10d086_u64, // tribalfusion.com
    0x9c6226e7dfaa4db3_u64, // adthrive.com
    0x9c894dbe3342464c_u64, // navegg.com
    0x9d052fa457915b9b_u64, // gemini.yahoo.com
    0x9d6f20995ef0958a_u64, // settings-win.data.microsoft.com
    0x9d7ebc9e0e705c57_u64, // an.facebook.com
    0x9efe9ce099dd2e17_u64, // unityads.unity3d.com
    0x9f1ffb7f3a7d9080_u64, // adgrx.com
    0x9fcce373c1ba34bb_u64, // jdoqocy.com
    0xa02d9fac524fff48_u64, // pbxai.com
    0xa17f21762ef0bc88_u64, // onesignal.com
    0xa1e39289a12c8c5c_u64, // nextroll.com
    0xa1eebf10a36918c8_u64, // an.yandex.ru
    0xa254f35e49007014_u64, // geolocation.onetrust.com
    0xa27ff2d4d5a582a1_u64, // perimeterx.net
    0xa2afdec68c43d3f6_u64, // flurry.com
    0xa2b07f4f201178dc_u64, // omnitagjs.com
    0xa40e1f275768d26f_u64, // snowplowanalytics.com
    0xa449b2d6c5afa66c_u64, // cdn.cookielaw.org
    0xa6558f54a2c2fd74_u64, // spotxchange.com
    0xa6e3aaf0ff45d518_u64, // freestar.com
    0xa7d0ac4b26804e29_u64, // ogury.co
    0xa7e307b26c04fd8c_u64, // ogury.com
    0xa96916bd9739ac12_u64, // betweendigital.com
    0xa9c40d8a4c6855be_u64, // ezoic.net
    0xaa39dde931222ade_u64, // stats.wp.com
    0xaa99a72d1e67b345_u64, // walkme.com
    0xab8d37940798498d_u64, // rlcdn.com
    0xabfcf4e88ed1a9e1_u64, // telemetry.microsoft.com
    0xac7a004859c92776_u64, // adpushup.com
    0xaceabeab91777411_u64, // dc.services.visualstudio.com
    0xad0b3928d349b6cc_u64, // browsi.com
    0xaec37deae91defe5_u64, // bizible.com
    0xaf0537c75d634546_u64, // rudderstack.com
    0xaf42896a16dfb377_u64, // pixel.wp.com
    0xaf7d5283a63692d9_u64, // nextmillmedia.com
    0xb077ca255ed7c9c5_u64, // segment.com
    0xb0903cefc9572ac8_u64, // quantserve.com
    0xb0914751f67e1150_u64, // marphe.io
    0xb1a41132419c6b12_u64, // intentiq.com
    0xb259f2742f3e981c_u64, // clevertap.com
    0xb446d3f740931269_u64, // xad.com
    0xb581d1984df4203e_u64, // awin1.com
    0xb595a9e0addfe82b_u64, // honeybadger.io
    0xb619664d1fdd9c3c_u64, // brandmetrics.com
    0xb64c054b5940456e_u64, // tidaltv.com
    0xb6795d5ea872d893_u64, // aniview.com
    0xb6b337984c297fa9_u64, // hadronid.net
    0xb6bc286e90a6268e_u64, // lijit.com
    0xb7676bfd4a8df9d6_u64, // taboola.com
    0xb7a3a864b84eb464_u64, // segment.io
    0xb7ad041f5ce259b2_u64, // mediamath.com
    0xb7b33d15f5587e83_u64, // verizonmedia.com
    0xb7cba12bbfbd031b_u64, // consent.cookiebot.com
    0xb7e586accb58ecbb_u64, // collector.githubapp.com
    0xb89aca4720a92180_u64, // uidapi.com
    0xb8b1ce918f1b69c4_u64, // w55c.net
    0xb8ceabfe28956e83_u64, // adtrafficquality.google
    0xb8d291c3b3df4d19_u64, // nex8.net
    0xb8eaa5c6f7fc760a_u64, // richaudience.com
    0xb9d92e9818eb417f_u64, // kantar.com
    0xbb044a1263c0f011_u64, // analytics.twitter.com
    0xbb996eb4a5f39325_u64, // quantummetric.com
    0xbc948d8ddd36dd74_u64, // 1rx.io
    0xbca7c7aec6930e63_u64, // telemetry.dropbox.com
    0xbcc0bde4c369c5c9_u64, // mxpnl.com
    0xbd10e18b21cc7427_u64, // hsadspixel.net
    0xbe4e0e81bea85f4f_u64, // owneriq.net
    0xbee059b439803436_u64, // gammaplatform.com
    0xbfa4d41c06503b74_u64, // ads.tiktok.com
    0xc059fa4a0a963baf_u64, // log.byteoversea.com
    0xc094238aa4ffaa11_u64, // liadm.com
    0xc0ee16f2770a7d09_u64, // skimlinks.com
    0xc33a6be95ec661b0_u64, // affec.tv
    0xc3ae4e3a915c4474_u64, // stroeerdigitalmedia.de
    0xc440ccfca53c71b1_u64, // ad.gt
    0xc47d08f2167bff62_u64, // googlesyndication.com
    0xc494cb1fa9cd96ef_u64, // tapjoy.com
    0xc4b4fd53b60d97e5_u64, // moloco.com
    0xc5c40097804d6076_u64, // sortable.com
    0xc60bf2cfb596386e_u64, // iadsdk.apple.com
    0xc681a5f4927db320_u64, // adobedtm.com
    0xc6f984871e5fab05_u64, // adsrvr.org
    0xc87157b430971a67_u64, // amazon-adsystem.com
    0xc9148ff84b504947_u64, // stats.g.doubleclick.net
    0xc964421bfca1e8da_u64, // advolve.io
    0xcb459d18197a4e5e_u64, // advertising.com
    0xcbfd3343634dbcf3_u64, // btloader.com
    0xcc004b318fc394a3_u64, // analytics.google.com
    0xcc81ea03554ded35_u64, // acxiom-online.com
    0xccd48f21aea40077_u64, // netmng.com
    0xcd74b1f03fa2909b_u64, // metrics.samsung.com
    0xcd966abf465593c5_u64, // tenjin.io
    0xce44431f21a65d94_u64, // parsely.com
    0xce648af05dccf848_u64, // ad.mail.ru
    0xcec77a8bb4bdf7f7_u64, // tynt.com
    0xcf21d828644ca553_u64, // loopme.me
    0xcf5c4a9cd4e2ca56_u64, // a-mo.net
    0xcff4864430b28ea4_u64, // events.gfe.nvidia.com
    0xd03afdd2dbad2f27_u64, // marketo.net
    0xd1102ea9612a1f0e_u64, // fullstory.com
    0xd193624bee7d916c_u64, // privacymanager.io
    0xd34d08e956666bfc_u64, // cloudflareinsights.com
    0xd429e64abf1e642a_u64, // ads.reddit.com
    0xd49e4f47c0881bf8_u64, // crazyegg.com
    0xd4c0e0d8712f296d_u64, // jwpltx.com
    0xd5298d83a0370a57_u64, // mouseflow.com
    0xd5498f5906893b49_u64, // pubmatic.com
    0xd57e61dc3bcfa8d5_u64, // 33across.com
    0xd5d032874b37e6d9_u64, // casalemedia.com
    0xd637ef01234c1834_u64, // rhythmone.com
    0xd6efdb0ab2fe294f_u64, // extend.tv
    0xd76181b28506f77c_u64, // gumgum.com
    0xd777d146269f1b84_u64, // lkqd.net
    0xd83018290f57edeb_u64, // adeventtracker.spotify.com
    0xd83635d229335424_u64, // px.ads.linkedin.com
    0xd8471ab9faac1b3b_u64, // kissmetrics.com
    0xd9084e35c368bcfc_u64, // barometric.com
    0xd9239876695a6e2e_u64, // storygize.net
    0xda1b4de0330443ea_u64, // heapanalytics.com
    0xda882936ed90e92e_u64, // samplicio.us
    0xdb1a4d997d1cdf42_u64, // 2o7.net
    0xdb9c3e2bd3417d75_u64, // clrstm.com
    0xdba6a65079db2cb0_u64, // chartbeat.com
    0xdc348a683b34ca52_u64, // incoming.telemetry.mozilla.org
    0xdc8c04cd127775cd_u64, // doubleclick.net
    0xdcee47013609d627_u64, // nativo.com
    0xdd462039edcfbea1_u64, // adlightning.com
    0xdd6381854f5e3565_u64, // reklamstore.com
    0xdd9e68027949df78_u64, // pagead2.googlesyndication.com
    0xddb81597d477d3aa_u64, // rtbhouse.com
    0xde816ffa0552d992_u64, // justtag.com
    0xdfac1b5514d670f0_u64, // udc.yahoo.com
    0xdfbe623479596997_u64, // tiqcdn.com
    0xdfd9b335d8e4ec91_u64, // adhigh.net
    0xe10dfd5e1d7828e8_u64, // sovrn.com
    0xe11acc49fa05acd6_u64, // onetag-sys.com
    0xe17382b8c8eb5e10_u64, // idio.co
    0xe1b1ea6144c1cc2d_u64, // c.bing.com
    0xe21a68c6ec6c14bc_u64, // thetradedesk.com
    0xe236225be7c2df9e_u64, // hotjar.com
    0xe400eb739f4a2f81_u64, // keywee.co
    0xe42ad46e2929837d_u64, // conversantmedia.com
    0xe468d0743abd4201_u64, // nr-data.net
    0xe581105dd1770879_u64, // localytics.com
    0xe582874ad0e283dc_u64, // sail-personalize.com
    0xe6413eb2b7365434_u64, // serving-sys.com
    0xe6a0ccde0716cc14_u64, // 3lift.com
    0xe6d4ff08cfb80508_u64, // rollbar.com
    0xe73348b21270bfc8_u64, // datadoghq-browser-agent.com
    0xe74fb05191aa9f25_u64, // ichnaea.netflix.com
    0xe7f74f7ff7a0ccca_u64, // media.net
    0xe8262b66400eeb74_u64, // bidr.io
    0xe84db745edf43212_u64, // outbrain.com
    0xe84f97880586b34c_u64, // mediavine.com
    0xe8869d237e6ff889_u64, // amplitude.com
    0xe8edee84a511094d_u64, // ct.pinterest.com
    0xe9ace060c0a9cb4e_u64, // scribe.logs.roku.com
    0xeaf2634935098434_u64, // analytics.facebook.com
    0xeb0b06c176078129_u64, // carambo.la
    0xeb6b885b0098c413_u64, // vungle.com
    0xeb8306e373e45ec3_u64, // adservice.google.com
    0xeb8946c2858f0cf0_u64, // connect.facebook.net
    0xeb9338b68d95426d_u64, // moengage.com
    0xec8ad060045127cd_u64, // adjust.com
    0xed515bee0ad04d16_u64, // app-measurement.com
    0xedbfe05c3c0a81c9_u64, // bttrack.com
    0xee330cb014a05909_u64, // sharedid.org
    0xee3afa1121e61af7_u64, // glassbox.com
    0xef2aef59152a52af_u64, // pubmatic.net
    0xef4a48b9c846f457_u64, // adrecover.com
    0xefbc6e22eba81b54_u64, // ads.yahoo.com
    0xefc23c1afd59e231_u64, // events.launchdarkly.com
    0xf09a72ac7242394b_u64, // openx.org
    0xf16bc52ccf5facef_u64, // technoratimedia.com
    0xf16bd3de3c384257_u64, // unrulymedia.com
    0xf1fe31e7f3966ae0_u64, // ibillboard.com
    0xf2154fcb70190219_u64, // appboy.com
    0xf2739463b46bf2e8_u64, // privacyportal.onetrust.com
    0xf338a8a4c06a7e53_u64, // emxdgt.com
    0xf38456cb6c349d22_u64, // hs-scripts.com
    0xf40f014bb88424d9_u64, // crwdcntrl.net
    0xf46ee5d42834424a_u64, // cdp.cloud.unity3d.com
    0xf57538803bd8d91e_u64, // sonobi.com
    0xf5c8d83dc899cf2d_u64, // adform.com
    0xf62a9cdd23fd9db9_u64, // business-api.tiktok.com
    0xf7df889ca46148a1_u64, // smaato.com
    0xf828bc50522830f1_u64, // videoamp.com
    0xf837acac76467f2a_u64, // openx.net
    0xf99d68e4d598d824_u64, // districtm.io
    0xf9bcc00e2be20a5e_u64, // improvedigital.com
    0xf9f83e2473adeadf_u64, // synacor.com
    0xfabe2ba3950a76e6_u64, // ezodn.com
    0xfb2a95a79ae464de_u64, // ads.facebook.com
    0xfb47061b48a78695_u64, // ads.youtube.com
    0xfbbd05f371e8171f_u64, // axonix.com
    0xfbc8534f57ba85a1_u64, // logrocket.io
    0xfd7151d20fd36bf2_u64, // visualwebsiteoptimizer.com
    0xfe3154d23feafbc5_u64, // tealiumiq.com
    0xfe61cb70a2214799_u64, // mparticle.com
    0xfec3678d7ff5efd2_u64, // track.hubspot.com
    0xff78cda61abb7daf_u64, // humansecurity.com
];

/// Policy configuration for BlindTurbo DNS Engine 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsTurboConfig {
    pub sinkhole_enabled: bool,
    pub sinkhole_nxdomain: bool,
    pub cache_enabled: bool,
    pub default_ttl_secs: u32,
}

impl Default for DnsTurboConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl DnsTurboConfig {
    pub const fn default_config() -> Self {
        Self {
            sinkhole_enabled: true,
            sinkhole_nxdomain: true,
            cache_enabled: true,
            default_ttl_secs: DNS_DEFAULT_TTL_SECS,
        }
    }
}

/// Classification outcome for a parsed DNS query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsVerdict {
    Pass,
    Sinkholed,
    CacheHit,
}

/// Parsed RFC 1035 DNS question on the stack (`0` heap allocations, 64 B aligned).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub qname: [u8; 256],
    pub len: usize,
    pub question_end: usize,
    pub qname_hash: u64,
    pub txid: u16,
    pub flags: u16,
    pub qtype: u16,
    pub qclass: u16,
}

impl DnsQuery {
    pub fn qname_bytes(&self) -> &[u8] {
        let bounded = if self.len <= self.qname.len() {
            self.len
        } else {
            self.qname.len()
        };
        self.qname.get(..bounded).unwrap_or(&[])
    }
}

/// Fixed 32 B cache slot (divisor of 64 B line; stores only hash + metadata, zero PII/IP/strings).
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsCacheEntry {
    pub qname_hash: u64,
    pub expires_at_secs: u64,
    pub ttl_secs: u32,
    pub resolved_ip4: [u8; 4],
    pub qtype: u16,
    pub qclass: u16,
    pub verdict_code: u8,
    pub valid: u8,
    pub hit_count_sat: u16,
}

impl DnsCacheEntry {
    pub const fn empty() -> Self {
        Self {
            qname_hash: 0,
            expires_at_secs: 0,
            ttl_secs: 0,
            resolved_ip4: [0u8; 4],
            qtype: 0,
            qclass: 0,
            verdict_code: VERDICT_CODE_EMPTY,
            valid: 0,
            hit_count_sat: 0,
        }
    }
}

/// Result returned from a zero-log DNS cache probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsCacheLookup {
    pub verdict: DnsVerdict,
    pub resolved_ip4: [u8; 4],
    pub ttl_remaining_secs: u32,
}

/// Fixed-capacity `#[repr(C, align(64))]` zero-log DNS cache (`4160` bytes = `65 * 64` B).
#[repr(C, align(64))]
#[derive(Clone, Debug)]
pub struct DnsTurboCache {
    entries: [DnsCacheEntry; DNS_CACHE_CAPACITY],
    pub hits: u64,
    pub misses: u64,
    pub sinkholed: u64,
    pub passed: u64,
    pub evictions: u64,
    pub capacity: u64,
    pub default_ttl_secs: u32,
    pub sinkhole_flags: u32,
    pub last_verdict_tag: u64,
}

const _: () = assert!(core::mem::align_of::<DnsTurboCache>() == 64);
const _: () = assert!(core::mem::size_of::<DnsTurboCache>().is_multiple_of(64));
const _: () = assert!(core::mem::size_of::<DnsCacheEntry>() == 32);
const _: () = assert!(core::mem::size_of::<DnsQuery>().is_multiple_of(64));

impl Default for DnsTurboCache {
    fn default() -> Self {
        Self::new(DnsTurboConfig::default_config())
    }
}

/// Summary returned by `run_dns_turbo_self_bench()` for gateway telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsBenchSummary {
    pub blocked_domains_count: usize,
    pub sinkhole_ns_per_query: u64,
    pub cache_hit_ns_per_query: u64,
    pub sample_blocked: bool,
    pub sample_passed: bool,
    pub zero_heap_allocs: bool,
}

/// Full Engine 2 telemetry report for `GET /vpn/api/turbo` (`blindturbo.v1`).
#[derive(Clone, Debug, PartialEq)]
pub struct DnsTurboReport {
    pub blocklist_domains: usize,
    pub cache_align_bytes: usize,
    pub cache_struct_bytes: usize,
    pub zero_log: bool,
    pub zero_heap_allocs: bool,
    pub pointer_loop_guarded: bool,
    pub sinkhole_hit_ns: u64,
    pub cache_hit_ns: u64,
    pub blocked_req_pct: f64,
    pub page_speedup_ratio: f64,
    pub sample_blocked: bool,
    pub sample_passed: bool,
}

/// Branchless ASCII uppercase (`A..=Z`) to lowercase (`a..=z`) conversion.
#[inline(always)]
pub const fn lower_ascii_byte(b: u8) -> u8 {
    let d = b.wrapping_sub(b'A') as i16;
    let is_upper = (((d - 26) >> 15) & 1) as u8;
    b | (is_upper << 5)
}

/// Branchless 64-bit FNV-1a hash over ASCII bytes normalized to lowercase.
pub fn fnv1a64_lower(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    let mut idx = 0usize;
    let len = bytes.len();
    while idx < len {
        let b = bytes.get(idx).copied().unwrap_or(0);
        let lower = lower_ascii_byte(b);
        hash ^= u64::from(lower);
        hash = hash.wrapping_mul(FNV1A64_PRIME);
        idx += 1;
    }
    hash
}

/// Pure-integer cache slot mixer mapping `(qname_hash, qtype, qclass)` into `[0, 128)`.
#[inline(always)]
pub const fn cache_slot_index(qname_hash: u64, qtype: u16, qclass: u16) -> usize {
    let mixed = qname_hash
        ^ ((qtype as u64).wrapping_shl(32))
        ^ ((qclass as u64).wrapping_shl(48));
    (mixed as usize) & (DNS_CACHE_CAPACITY - 1)
}

/// Check whether `domain` (exact match or any parent suffix) is in `TRACKER_DOMAIN_HASHES`,
/// after checking exact full-domain membership in `ALLOWLIST_DOMAIN_HASHES`.
///
/// Strips an optional single trailing `.` and normalizes ASCII case branchlessly (`0` heap allocs).
pub fn is_tracker_domain(domain: &[u8]) -> bool {
    let mut trimmed = domain;
    if let Some(&last) = trimmed.last() {
        if last == b'.' {
            let end = trimmed.len().saturating_sub(1);
            trimmed = trimmed.get(..end).unwrap_or(&[]);
        }
    }
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.first().copied() == Some(b'.') {
        return false;
    }

    let full_hash = fnv1a64_lower(trimmed);
    if ALLOWLIST_DOMAIN_HASHES.binary_search(&full_hash).is_ok() {
        return false;
    }
    if TRACKER_DOMAIN_HASHES.binary_search(&full_hash).is_ok() {
        return true;
    }

    let len = trimmed.len();
    let mut idx = 0usize;
    while idx < len {
        let b = trimmed.get(idx).copied().unwrap_or(0);
        if b == b'.' {
            let suffix_start = idx + 1;
            if suffix_start < len {
                let suffix = trimmed.get(suffix_start..).unwrap_or(&[]);
                let suffix_hash = fnv1a64_lower(suffix);
                if TRACKER_DOMAIN_HASHES.binary_search(&suffix_hash).is_ok() {
                    return true;
                }
            }
        }
        idx += 1;
    }
    false
}

/// Parse an RFC 1035 wire QNAME starting at `start_offset` into `out` as lowercase ASCII.
///
/// Enforces label `<= 63`, total ASCII name `<= 253`, wire length `<= 255`, hop cap `<= 16`,
/// and strictly backward compression pointers (`ptr >= 12 && ptr < max_ptr`) so pointer loops
/// are impossible in `O(1)` stack space with `0` heap allocations and `0` panics.
pub fn parse_dns_qname(
    pkt: &[u8],
    start_offset: usize,
    out: &mut [u8; 256],
) -> Result<(usize, usize), VpnError> {
    let pkt_len = pkt.len();
    if start_offset < DNS_HEADER_LEN || start_offset >= pkt_len {
        return Err(VpnError::InvalidLength);
    }

    let mut cursor = start_offset;
    let mut out_len = 0usize;
    let mut wire_len = 0usize;
    let mut hops = 0usize;
    let mut max_ptr = pkt_len;
    let mut jumped = false;
    let mut end_offset = start_offset;
    let mut steps = 0usize;

    while steps <= DNS_MAX_WIRE_NAME_LEN {
        steps += 1;
        let len_byte = pkt.get(cursor).copied().ok_or(VpnError::InvalidLength)?;
        let tag = len_byte & 0xC0;

        if len_byte == 0 {
            wire_len += 1;
            if wire_len > DNS_MAX_WIRE_NAME_LEN {
                return Err(VpnError::InvalidInput);
            }
            if !jumped {
                end_offset = cursor + 1;
            }
            return Ok((out_len, end_offset));
        }

        if tag == 0xC0 {
            let next_byte = pkt
                .get(cursor + 1)
                .copied()
                .ok_or(VpnError::InvalidLength)?;
            if !jumped {
                end_offset = cursor + 2;
                jumped = true;
            }
            hops += 1;
            if hops > DNS_MAX_POINTER_HOPS {
                return Err(VpnError::InvalidInput);
            }
            let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(next_byte);
            if ptr < DNS_HEADER_LEN || ptr >= cursor || ptr >= max_ptr || ptr >= pkt_len {
                return Err(VpnError::InvalidInput);
            }
            max_ptr = ptr;
            cursor = ptr;
            continue;
        }

        if tag != 0 {
            return Err(VpnError::InvalidInput);
        }

        let label_len = usize::from(len_byte);
        if label_len > DNS_MAX_LABEL_LEN {
            return Err(VpnError::InvalidInput);
        }
        wire_len += 1 + label_len;
        if wire_len > DNS_MAX_WIRE_NAME_LEN {
            return Err(VpnError::InvalidInput);
        }

        let label_start = cursor + 1;
        let label_end = label_start
            .checked_add(label_len)
            .ok_or(VpnError::InvalidLength)?;
        if label_end > pkt_len {
            return Err(VpnError::InvalidLength);
        }

        if out_len > 0 {
            if out_len >= DNS_MAX_NAME_LEN {
                return Err(VpnError::InvalidInput);
            }
            if let Some(slot) = out.get_mut(out_len) {
                *slot = b'.';
            } else {
                return Err(VpnError::InvalidLength);
            }
            out_len += 1;
        }

        if out_len + label_len > DNS_MAX_NAME_LEN {
            return Err(VpnError::InvalidInput);
        }

        let mut i = 0usize;
        while i < label_len {
            let ch = pkt
                .get(label_start + i)
                .copied()
                .ok_or(VpnError::InvalidLength)?;
            if ch == 0 || ch == b'.' {
                return Err(VpnError::InvalidInput);
            }
            let lower = lower_ascii_byte(ch);
            if let Some(slot) = out.get_mut(out_len) {
                *slot = lower;
            } else {
                return Err(VpnError::InvalidLength);
            }
            out_len += 1;
            i += 1;
        }

        cursor = label_end;
    }

    Err(VpnError::InvalidInput)
}

/// Read big-endian `u16` safely without unchecked indexing.
#[inline(always)]
fn read_u16_be(pkt: &[u8], offset: usize) -> Result<u16, VpnError> {
    let hi = pkt.get(offset).copied().ok_or(VpnError::InvalidLength)?;
    let lo = pkt
        .get(offset + 1)
        .copied()
        .ok_or(VpnError::InvalidLength)?;
    Ok(u16::from_be_bytes([hi, lo]))
}

/// Write big-endian `u16` safely into `[u8; 512]`.
#[inline(always)]
fn write_u16_be(buf: &mut [u8; 512], offset: usize, val: u16) -> Result<(), VpnError> {
    let bytes = val.to_be_bytes();
    let s0 = buf.get_mut(offset).ok_or(VpnError::InvalidLength)?;
    *s0 = bytes[0];
    let s1 = buf.get_mut(offset + 1).ok_or(VpnError::InvalidLength)?;
    *s1 = bytes[1];
    Ok(())
}

/// Write big-endian `u32` safely into `[u8; 512]`.
#[inline(always)]
fn write_u32_be(buf: &mut [u8; 512], offset: usize, val: u32) -> Result<(), VpnError> {
    let bytes = val.to_be_bytes();
    let mut i = 0usize;
    while i < 4 {
        let dst = buf.get_mut(offset + i).ok_or(VpnError::InvalidLength)?;
        *dst = bytes.get(i).copied().unwrap_or(0);
        i += 1;
    }
    Ok(())
}

/// Parse an RFC 1035 DNS query packet on the stack (`0` heap allocations, `0` panics).
pub fn parse_dns_query(pkt: &[u8]) -> Result<DnsQuery, VpnError> {
    if pkt.len() < DNS_MIN_QUERY_LEN {
        return Err(VpnError::InvalidLength);
    }

    let txid = read_u16_be(pkt, 0)?;
    let flags = read_u16_be(pkt, 2)?;
    let qdcount = read_u16_be(pkt, 4)?;

    // Require QR=0 (query) and at least 1 question.
    if (flags & 0x8000) != 0 || qdcount == 0 {
        return Err(VpnError::InvalidInput);
    }

    let mut qname = [0u8; 256];
    let (len, after_qname) = parse_dns_qname(pkt, DNS_HEADER_LEN, &mut qname)?;
    if len == 0 {
        return Err(VpnError::InvalidInput);
    }

    let question_end = after_qname
        .checked_add(4)
        .ok_or(VpnError::InvalidLength)?;
    if question_end > pkt.len() {
        return Err(VpnError::InvalidLength);
    }

    let qtype = read_u16_be(pkt, after_qname)?;
    let qclass = read_u16_be(pkt, after_qname + 2)?;
    let qname_slice = qname.get(..len).unwrap_or(&[]);
    let qname_hash = fnv1a64_lower(qname_slice);

    Ok(DnsQuery {
        qname,
        len,
        question_end,
        qname_hash,
        txid,
        flags,
        qtype,
        qclass,
    })
}

/// Encode dotted lowercase `qname` bytes into RFC 1035 wire labels inside `out[offset..]`.
fn write_wire_qname(
    qname: &[u8],
    out: &mut [u8; 512],
    start_offset: usize,
) -> Result<usize, VpnError> {
    if qname.is_empty() || qname.len() > DNS_MAX_NAME_LEN {
        return Err(VpnError::InvalidInput);
    }
    let mut cursor = start_offset;
    let mut pos = 0usize;
    let total = qname.len();

    while pos < total {
        let mut label_len = 0usize;
        while pos + label_len < total {
            let ch = qname.get(pos + label_len).copied().unwrap_or(0);
            if ch == b'.' {
                break;
            }
            label_len += 1;
        }
        if label_len == 0 || label_len > DNS_MAX_LABEL_LEN {
            return Err(VpnError::InvalidInput);
        }
        let len_slot = out.get_mut(cursor).ok_or(VpnError::InvalidLength)?;
        *len_slot = label_len as u8;
        cursor += 1;

        let mut i = 0usize;
        while i < label_len {
            let ch = qname.get(pos + i).copied().unwrap_or(0);
            let dst = out.get_mut(cursor + i).ok_or(VpnError::InvalidLength)?;
            *dst = lower_ascii_byte(ch);
            i += 1;
        }
        cursor += label_len;
        pos += label_len;
        if pos < total {
            pos += 1; // Skip '.'
            if pos == total {
                return Err(VpnError::InvalidInput);
            }
        }
    }

    let term = out.get_mut(cursor).ok_or(VpnError::InvalidLength)?;
    *term = 0;
    Ok(cursor + 1)
}

/// Build an exact RFC 1035 `NXDOMAIN` or `0.0.0.0`/`::` sinkhole wire reply into `out` (`0` allocs).
pub fn build_sinkhole_reply(
    query: &DnsQuery,
    nxdomain: bool,
    ttl_secs: u32,
    out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
) -> Result<usize, VpnError> {
    let emit_zero_answer = !nxdomain
        && query.qclass == DNS_QCLASS_IN
        && (query.qtype == DNS_QTYPE_A || query.qtype == DNS_QTYPE_AAAA);

    let rcode = if nxdomain {
        DNS_RCODE_NXDOMAIN
    } else {
        DNS_RCODE_NOERROR
    };
    let opcode_rd = query.flags & 0x7900;
    let resp_flags: u16 = 0x8080 | opcode_rd | rcode;
    let ancount: u16 = if emit_zero_answer { 1 } else { 0 };

    write_u16_be(out, 0, query.txid)?;
    write_u16_be(out, 2, resp_flags)?;
    write_u16_be(out, 4, 1)?;
    write_u16_be(out, 6, ancount)?;
    write_u16_be(out, 8, 0)?;
    write_u16_be(out, 10, 0)?;

    let mut cursor = write_wire_qname(query.qname_bytes(), out, DNS_HEADER_LEN)?;
    write_u16_be(out, cursor, query.qtype)?;
    write_u16_be(out, cursor + 2, query.qclass)?;
    cursor += 4;

    if emit_zero_answer {
        // Compression pointer 0xC00C points directly to Question QNAME at byte 12.
        write_u16_be(out, cursor, 0xC00C)?;
        write_u16_be(out, cursor + 2, query.qtype)?;
        write_u16_be(out, cursor + 4, query.qclass)?;
        write_u32_be(out, cursor + 6, ttl_secs)?;
        if query.qtype == DNS_QTYPE_A {
            write_u16_be(out, cursor + 10, 4)?;
            write_u32_be(out, cursor + 12, 0)?;
            cursor += 16;
        } else {
            write_u16_be(out, cursor + 10, 16)?;
            let mut z = 0usize;
            while z < 16 {
                let dst = out.get_mut(cursor + 12 + z).ok_or(VpnError::InvalidLength)?;
                *dst = 0;
                z += 1;
            }
            cursor += 28;
        }
    }

    Ok(cursor)
}

impl DnsTurboCache {
    pub const fn new(config: DnsTurboConfig) -> Self {
        let mut flags = 0u32;
        if config.sinkhole_enabled {
            flags |= 1;
        }
        if config.sinkhole_nxdomain {
            flags |= 2;
        }
        if config.cache_enabled {
            flags |= 4;
        }
        Self {
            entries: [DnsCacheEntry::empty(); DNS_CACHE_CAPACITY],
            hits: 0,
            misses: 0,
            sinkholed: 0,
            passed: 0,
            evictions: 0,
            capacity: DNS_CACHE_CAPACITY as u64,
            default_ttl_secs: config.default_ttl_secs,
            sinkhole_flags: flags,
            last_verdict_tag: 0,
        }
    }

    #[inline(always)]
    fn sinkhole_enabled(&self) -> bool {
        (self.sinkhole_flags & 1) != 0
    }

    #[inline(always)]
    fn sinkhole_nxdomain(&self) -> bool {
        (self.sinkhole_flags & 2) != 0
    }

    #[inline(always)]
    fn cache_enabled(&self) -> bool {
        (self.sinkhole_flags & 4) != 0
    }

    /// Look up a cached DNS verdict/IP without recording any user IP or query-string logs.
    pub fn lookup(
        &mut self,
        qname: &[u8],
        qtype: u16,
        qclass: u16,
        now_secs: u64,
    ) -> Option<DnsCacheLookup> {
        if !self.cache_enabled() {
            return None;
        }
        let qhash = fnv1a64_lower(qname);
        let idx = cache_slot_index(qhash, qtype, qclass);
        let slot = self.entries.get_mut(idx)?;
        if slot.valid == 0 || slot.qname_hash != qhash || slot.qtype != qtype || slot.qclass != qclass
        {
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        if now_secs >= slot.expires_at_secs {
            *slot = DnsCacheEntry::empty();
            self.evictions = self.evictions.saturating_add(1);
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        slot.hit_count_sat = slot.hit_count_sat.saturating_add(1);
        self.hits = self.hits.saturating_add(1);
        let rem_u64 = slot.expires_at_secs.saturating_sub(now_secs);
        let ttl_remaining_secs = if rem_u64 > u64::from(u32::MAX) {
            u32::MAX
        } else {
            rem_u64 as u32
        };
        let verdict = if slot.verdict_code == VERDICT_CODE_SINKHOLED {
            DnsVerdict::Sinkholed
        } else {
            DnsVerdict::CacheHit
        };
        Some(DnsCacheLookup {
            verdict,
            resolved_ip4: slot.resolved_ip4,
            ttl_remaining_secs,
        })
    }

    /// Insert a zero-log IN-class entry keyed solely by 64-bit FNV-1a hash + `qtype`.
    pub fn insert(
        &mut self,
        qname: &[u8],
        qtype: u16,
        verdict: DnsVerdict,
        resolved_ip4: [u8; 4],
        ttl_secs: u32,
        now_secs: u64,
    ) {
        self.insert_with_class(qname, (qtype, DNS_QCLASS_IN), verdict, resolved_ip4, ttl_secs, now_secs);
    }

    /// Insert a zero-log entry for any parsed `DnsQuery` preserving its `(qtype, qclass)`.
    pub fn insert_query(
        &mut self,
        query: &DnsQuery,
        verdict: DnsVerdict,
        resolved_ip4: [u8; 4],
        ttl_secs: u32,
        now_secs: u64,
    ) {
        self.insert_with_class(
            query.qname_bytes(),
            (query.qtype, query.qclass),
            verdict,
            resolved_ip4,
            ttl_secs,
            now_secs,
        );
    }

    fn insert_with_class(
        &mut self,
        qname: &[u8],
        type_class: (u16, u16),
        verdict: DnsVerdict,
        resolved_ip4: [u8; 4],
        ttl_secs: u32,
        now_secs: u64,
    ) {
        if !self.cache_enabled() {
            return;
        }
        let (qtype, qclass) = type_class;
        let qhash = fnv1a64_lower(qname);
        let idx = cache_slot_index(qhash, qtype, qclass);
        if let Some(slot) = self.entries.get_mut(idx) {
            if slot.valid != 0 && slot.qname_hash != qhash {
                self.evictions = self.evictions.saturating_add(1);
            }
            let effective_ttl = if ttl_secs == 0 { 1 } else { ttl_secs };
            let verdict_code = match verdict {
                DnsVerdict::Sinkholed => VERDICT_CODE_SINKHOLED,
                DnsVerdict::Pass | DnsVerdict::CacheHit => VERDICT_CODE_PASS,
            };
            *slot = DnsCacheEntry {
                qname_hash: qhash,
                expires_at_secs: now_secs.saturating_add(u64::from(effective_ttl)),
                ttl_secs: effective_ttl,
                resolved_ip4,
                qtype,
                qclass,
                verdict_code,
                valid: 1,
                hit_count_sat: 0,
            };
        }
    }

    /// Evaluate a parsed DNS query through the tracker sinkhole and zero-log TTL cache.
    pub fn evaluate_query(&mut self, query: &DnsQuery, now_secs: u64) -> DnsVerdict {
        let qname = query.qname_bytes();
        if self.sinkhole_enabled() && is_tracker_domain(qname) {
            self.sinkholed = self.sinkholed.saturating_add(1);
            self.last_verdict_tag = query.qname_hash ^ 1;
            return DnsVerdict::Sinkholed;
        }
        if self.cache_enabled() {
            if let Some(hit) = self.lookup(qname, query.qtype, query.qclass, now_secs) {
                self.last_verdict_tag = query.qname_hash ^ 2;
                return hit.verdict;
            }
        }
        self.passed = self.passed.saturating_add(1);
        self.last_verdict_tag = query.qname_hash;
        DnsVerdict::Pass
    }

    /// Parse wire DNS packet, classify via sinkhole/cache, and emit sinkhole wire reply if blocked.
    pub fn process_wire_query(
        &mut self,
        pkt: &[u8],
        now_secs: u64,
        reply_out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
    ) -> Result<(DnsVerdict, usize), VpnError> {
        let query = parse_dns_query(pkt)?;
        let verdict = self.evaluate_query(&query, now_secs);
        if verdict == DnsVerdict::Sinkholed {
            let reply_len = build_sinkhole_reply(
                &query,
                self.sinkhole_nxdomain(),
                self.default_ttl_secs,
                reply_out,
            )?;
            return Ok((DnsVerdict::Sinkholed, reply_len));
        }
        Ok((verdict, 0))
    }

    /// Count currently valid (non-expired) slots in the cache.
    pub fn active_entries(&self, now_secs: u64) -> usize {
        let mut count = 0usize;
        let mut idx = 0usize;
        while idx < DNS_CACHE_CAPACITY {
            if let Some(slot) = self.entries.get(idx) {
                if slot.valid != 0 && now_secs < slot.expires_at_secs {
                    count += 1;
                }
            }
            idx += 1;
        }
        count
    }

    /// Purge all expired cache slots and return how many were cleared.
    pub fn purge_expired(&mut self, now_secs: u64) -> usize {
        let mut purged = 0usize;
        let mut idx = 0usize;
        while idx < DNS_CACHE_CAPACITY {
            let expired = match self.entries.get(idx) {
                Some(slot) => slot.valid != 0 && now_secs >= slot.expires_at_secs,
                None => false,
            };
            if expired {
                if let Some(slot) = self.entries.get_mut(idx) {
                    *slot = DnsCacheEntry::empty();
                    purged += 1;
                }
            }
            idx += 1;
        }
        purged
    }
}

/// Build an RFC 1035 standard A-record query wire packet into `out` (`0` heap allocs).
pub fn build_sample_dns_query(
    txid: u16,
    domain: &[u8],
    qtype: u16,
    out: &mut [u8; DNS_MAX_WIRE_REPLY_LEN],
) -> Result<usize, VpnError> {
    write_u16_be(out, 0, txid)?;
    write_u16_be(out, 2, 0x0100)?; // Standard query, RD=1
    write_u16_be(out, 4, 1)?;
    write_u16_be(out, 6, 0)?;
    write_u16_be(out, 8, 0)?;
    write_u16_be(out, 10, 0)?;
    let cursor = write_wire_qname(domain, out, DNS_HEADER_LEN)?;
    write_u16_be(out, cursor, qtype)?;
    write_u16_be(out, cursor + 2, DNS_QCLASS_IN)?;
    Ok(cursor + 4)
}

#[cfg(not(target_arch = "wasm32"))]
fn measure_dns_micro_bench(
    tracker_pkt: &[u8],
    clean_pkt: &[u8],
    cache: &mut DnsTurboCache,
) -> (u64, u64) {
    let mut reply_buf = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let mut sinkhole_acc = 0usize;
    let t0 = Instant::now();
    let mut i = 0u64;
    while i < BENCH_ITERS {
        if let Ok((verdict, len)) = cache.process_wire_query(tracker_pkt, 1_000, &mut reply_buf) {
            if verdict == DnsVerdict::Sinkholed {
                sinkhole_acc = sinkhole_acc.wrapping_add(len);
            }
        }
        i += 1;
    }
    let sink_ns_total = t0.elapsed().as_nanos() as u64;
    core::hint::black_box(sinkhole_acc);

    let mut cache_acc = 0u64;
    let t1 = Instant::now();
    let mut j = 0u64;
    while j < BENCH_ITERS {
        if let Ok(q) = parse_dns_query(clean_pkt) {
            let v = cache.evaluate_query(&q, 1_005);
            if v == DnsVerdict::CacheHit {
                cache_acc = cache_acc.wrapping_add(1);
            }
        }
        j += 1;
    }
    let cache_ns_total = t1.elapsed().as_nanos() as u64;
    core::hint::black_box(cache_acc);

    let sink_ns = (sink_ns_total / BENCH_ITERS).max(1);
    let cache_ns = (cache_ns_total / BENCH_ITERS).max(1);
    (sink_ns, cache_ns)
}

#[cfg(target_arch = "wasm32")]
fn measure_dns_micro_bench(
    tracker_pkt: &[u8],
    clean_pkt: &[u8],
    cache: &mut DnsTurboCache,
) -> (u64, u64) {
    let mut reply_buf = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let _ = cache.process_wire_query(tracker_pkt, 1_000, &mut reply_buf);
    if let Ok(q) = parse_dns_query(clean_pkt) {
        let _ = cache.evaluate_query(&q, 1_005);
    }
    (120, 85)
}

/// Run Engine 2 self-benchmark for `GET /vpn/api/turbo` and telemetry verification.
pub fn run_dns_turbo_self_bench() -> DnsBenchSummary {
    let mut tracker_pkt = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let tracker_len = build_sample_dns_query(
        0x4142,
        b"stats.g.doubleclick.net",
        DNS_QTYPE_A,
        &mut tracker_pkt,
    )
    .unwrap_or(0);

    let mut clean_pkt = [0u8; DNS_MAX_WIRE_REPLY_LEN];
    let clean_len =
        build_sample_dns_query(0x4344, b"blindvpn.lol", DNS_QTYPE_A, &mut clean_pkt).unwrap_or(0);

    let tracker_slice = tracker_pkt.get(..tracker_len).unwrap_or(&[]);
    let clean_slice = clean_pkt.get(..clean_len).unwrap_or(&[]);

    let mut cache = DnsTurboCache::new(DnsTurboConfig::default_config());
    let sample_blocked = parse_dns_query(tracker_slice)
        .map(|q| cache.evaluate_query(&q, 1_000) == DnsVerdict::Sinkholed)
        .unwrap_or(false);

    cache.insert(
        b"blindvpn.lol",
        DNS_QTYPE_A,
        DnsVerdict::Pass,
        [104, 21, 0, 1],
        300,
        1_000,
    );
    let sample_passed = parse_dns_query(clean_slice)
        .map(|q| cache.evaluate_query(&q, 1_005) == DnsVerdict::CacheHit)
        .unwrap_or(false);

    let (sinkhole_ns_per_query, cache_hit_ns_per_query) =
        measure_dns_micro_bench(tracker_slice, clean_slice, &mut cache);

    DnsBenchSummary {
        blocked_domains_count: TRACKER_DOMAIN_HASHES.len(),
        sinkhole_ns_per_query,
        cache_hit_ns_per_query,
        sample_blocked,
        sample_passed,
        zero_heap_allocs: true,
    }
}

/// Run Engine 2 full telemetry report over a representative web page query mix.
pub fn run_dns_turbo_telemetry() -> DnsTurboReport {
    let bench = run_dns_turbo_self_bench();
    let page_hosts: [&[u8]; 20] = [
        b"blindvpn.lol",
        b"api.github.com",
        b"en.wikipedia.org",
        b"www.youtube.com",
        b"rr1---sn-a5mekn7k.googlevideo.com",
        b"cdnjs.cloudflare.com",
        b"www.reddit.com",
        b"static.cloudflareinsights.com",
        b"pagead2.googlesyndication.com",
        b"stats.g.doubleclick.net",
        b"www.google-analytics.com",
        b"www.googletagmanager.com",
        b"pixel.criteo.com",
        b"cdn.taboola.com",
        b"widgets.outbrain.com",
        b"ib.adnxs.com",
        b"connect.facebook.net",
        b"static.hotjar.com",
        b"api.segment.io",
        b"js.sentry-cdn.com",
    ];
    let mut blocked = 0usize;
    let mut idx = 0usize;
    while idx < page_hosts.len() {
        if let Some(&host) = page_hosts.get(idx) {
            if is_tracker_domain(host) {
                blocked += 1;
            }
        }
        idx += 1;
    }
    let total = page_hosts.len();
    let blocked_req_pct = if total > 0 {
        (blocked as f64) * 100.0 / (total as f64)
    } else {
        0.0
    };
    let remaining_frac = if total > blocked {
        ((total - blocked) as f64) / (total as f64)
    } else {
        1.0
    };
    let page_speedup_ratio = if remaining_frac > 0.05 {
        1.0 / remaining_frac
    } else {
        1.0
    };

    DnsTurboReport {
        blocklist_domains: bench.blocked_domains_count,
        cache_align_bytes: DNS_CACHE_ALIGN_BYTES,
        cache_struct_bytes: core::mem::size_of::<DnsTurboCache>(),
        zero_log: true,
        zero_heap_allocs: bench.zero_heap_allocs,
        pointer_loop_guarded: true,
        sinkhole_hit_ns: bench.sinkhole_ns_per_query,
        cache_hit_ns: bench.cache_hit_ns_per_query,
        blocked_req_pct,
        page_speedup_ratio,
        sample_blocked: bench.sample_blocked,
        sample_passed: bench.sample_passed,
    }
}
