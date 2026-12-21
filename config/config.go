package config

import (
	"fmt"
	"strings"

	"github.com/alecthomas/kong"
)

var CLIConfig CLI
var Version string

// IgnoredEnv — env-переменные, которые точка NPVPN задала, но они не действуют (см. FixProbeSettings).
var IgnoredEnv []string

func Parse(version string) {
	Version = version
	ctx := kong.Parse(&CLIConfig,
		kong.Name("xray-checker"),
		kong.Description("Xray Checker: A Prometheus exporter for monitoring Xray proxies"),
		kong.Vars{
			"version": version,
		},
	)
	ignored, err := FixProbeSettings(&CLIConfig)
	ctx.FatalIfErrorf(err)
	IgnoredEnv = ignored
}

type CLI struct {
	Subscription struct {
		URLs           []string `name:"subscription-url" help:"URL(s) of the subscription (can be specified multiple times)" required:"true" env:"SUBSCRIPTION_URL"`
		Update         bool     `name:"subscription-update" help:"Refresh the subscription at the start of each proxy check" default:"true" env:"SUBSCRIPTION_UPDATE"`
		UpdateInterval int      `name:"subscription-update-interval" help:"Kept for compatibility. Refresh follows the proxy check interval" default:"300" env:"SUBSCRIPTION_UPDATE_INTERVAL"`
		JSONFormat     bool     `name:"subscription-json-format" help:"Request full JSON configs from the panel (sends app-like headers so grouped/balancer nodes are returned individually instead of collapsed share links)" default:"true" env:"SUBSCRIPTION_JSON_FORMAT"`
		UserAgent      string   `name:"subscription-user-agent" help:"Custom User-Agent for subscription requests (overrides the default and the --subscription-json-format preset)" default:"" env:"SUBSCRIPTION_USER_AGENT"`
		Headers        []string `name:"subscription-header" help:"Extra HTTP header for subscription requests in 'Key: Value' form (repeatable; env: comma-separated)" env:"SUBSCRIPTION_HEADERS"`
	} `embed:"" prefix:""`

	Proxy struct {
		CheckInterval         int      `name:"proxy-check-interval" help:"Interval for proxy checks in seconds" default:"120" env:"PROXY_CHECK_INTERVAL"`
		CheckConcurrency      int      `name:"proxy-check-concurrency" help:"Max proxies checked in parallel per cycle (0 = unlimited)" default:"0" env:"PROXY_CHECK_CONCURRENCY"`
		CheckMethod           string   `name:"proxy-check-method" help:"Method for checking proxy, ip, status or download" default:"download" env:"PROXY_CHECK_METHOD"`
		IpCheckUrl            string   `name:"proxy-ip-check-url" help:"Service URL for IP checking" default:"https://api.ipify.org?format=text" env:"PROXY_IP_CHECK_URL"`
		StatusCheckUrl        string   `name:"proxy-status-check-url" help:"Response status generator, used by check-method=status" default:"http://cp.cloudflare.com/generate_204" env:"PROXY_STATUS_CHECK_URL"`
		DownloadUrlTarget     []string `name:"proxy-download-url" help:"URL for file download checking, used by check-method=download" default:"https://speed.cloudflare.com/__down?bytes=100000,https://www.youtube.com/" env:"PROXY_DOWNLOAD_URL"`
		DownloadTimeout       int      `name:"proxy-download-timeout" help:"Timeout for download checking in seconds" default:"12" env:"PROXY_DOWNLOAD_TIMEOUT"`
		DownloadMinSize       int64    `name:"proxy-download-min-size" help:"Minimum bytes to download for successful check" default:"35000" env:"PROXY_DOWNLOAD_MIN_SIZE"`
		DownloadUrlCensor     []string `name:"proxy-download-url-censor" help:"URLs checked directly from the probe (no proxy), comma-separated: is the probe itself online" default:"https://max.ru/,https://ya.ru/,https://speed.cloudflare.com/__down?bytes=100000,https://telegram.org/dl/desktop/linux,https://www.youtube.com/" env:"PROXY_DOWNLOAD_URL_CENSOR"`
		DownloadCensorMinSize int64    `name:"proxy-download-censor-min-size" help:"Minimum bytes for a successful direct check" default:"18000" env:"PROXY_DOWNLOAD_CENSOR_MIN_SIZE"`
		PingUrl               []string `name:"proxy-ping-url" help:"Ping through each proxy like the INCY client, comma-separated URLs, each checked separately: GET without redirects, HTTP 200-399 within proxy-ping-timeout; up to 3 attempts per URL, passes if 2 succeed, otherwise the proxy fails; used by check-method=download, empty disables" default:"https://www.gstatic.com/generate_204" env:"PROXY_PING_URL"`
		PingTimeout           int      `name:"proxy-ping-timeout" help:"Timeout for one ping attempt in seconds (INCY shows n/a after 3; 8 so slow but working hosts do not alert)" default:"8" env:"PROXY_PING_TIMEOUT"`
		TelegramDcUrl         string   `name:"proxy-telegram-dc-url" help:"Check Telegram through each proxy like the app: MTProto req_pq to a Telegram data center over HTTP, passes on resPQ with our nonce; timeout and 2 of 3 attempts as ping; text after # is a report label; empty disables" default:"http://149.154.167.51/api#telegram-dc2" env:"PROXY_TELEGRAM_DC_URL"`
		Timeout               int      `name:"proxy-timeout" help:"Timeout for IP checking in seconds" default:"30" env:"PROXY_TIMEOUT"`
		SimulateLatency       bool     `name:"simulate-latency" help:"Whether to add latency to the response" default:"true" env:"SIMULATE_LATENCY"`
		ResolveDomains        bool     `name:"proxy-resolve-domains" help:"Resolve proxy server domains into IPs and expand configs" default:"true" env:"PROXY_RESOLVE_DOMAINS"`
	} `embed:"" prefix:""`

	Xray struct {
		StartPort int    `name:"xray-start-port" help:"Start port for proxy configuration" default:"10000" env:"XRAY_START_PORT"`
		LogLevel  string `name:"xray-log-level" help:"Xray log level (debug|info|warning|error|none)" default:"none" env:"XRAY_LOG_LEVEL"`
	} `embed:"" prefix:""`

	Metrics struct {
		Host      string `name:"metrics-host" help:"Host to listen on" default:"0.0.0.0" env:"METRICS_HOST"`
		Port      string `name:"metrics-port" help:"Port to listen on" default:"2112" env:"METRICS_PORT"`
		Protected bool   `name:"metrics-protected" help:"Whether metrics are protected by basic auth" default:"false" env:"METRICS_PROTECTED"`
		Username  string `name:"metrics-username" help:"Username for metrics if protected by basic auth" default:"metricsUser" env:"METRICS_USERNAME"`
		Password  string `name:"metrics-password" help:"Password for metrics if protected by basic auth" default:"MetricsVeryHardPassword" env:"METRICS_PASSWORD"`
		Instance  string `name:"metrics-instance" help:"Instance label for metrics" default:"" env:"METRICS_INSTANCE"`
		PushURL   string `name:"metrics-push-url" help:"Prometheus pushgateway URL (e.g. https://user:pass@host:port)" default:"" env:"METRICS_PUSH_URL"`
		BasePath  string `name:"metrics-base-path" help:"URL path to metrics (e.g. /xray/metrics)" default:"" env:"METRICS_BASE_PATH"`
	} `embed:"" prefix:""`

	Web struct {
		ShowServerDetails   bool   `name:"web-show-details" help:"Show server IP addresses and ports in web UI" default:"false" env:"WEB_SHOW_DETAILS"`
		Public              bool   `name:"web-public" help:"Make dashboard public (requires --metrics-protected)" default:"false" env:"WEB_PUBLIC"`
		TrustedExternalAuth bool   `name:"web-trusted-external-auth" help:"Allow server details in public mode when an external auth proxy protects the dashboard" default:"false" env:"WEB_TRUSTED_EXTERNAL_AUTH"`
		PublicShowProtocol  bool   `name:"web-public-show-protocol" help:"Show protocol badge on cards in public mode (always shown when not public)" default:"false" env:"WEB_PUBLIC_SHOW_PROTOCOL"`
		CustomAssetsPath    string `name:"web-custom-assets-path" help:"Path to custom assets directory (logo.svg, favicon.ico, custom.css, index.html)" default:"" env:"WEB_CUSTOM_ASSETS_PATH"`
	} `embed:"" prefix:""`

	Report struct {
		URL    string `name:"report-url" help:"URL to POST probe check results (telegram_bot API)" default:"" env:"REPORT_URL"`
		Token  string `name:"report-token" help:"Bearer token for report API" default:"" env:"REPORT_TOKEN"`
		Slug   string `name:"probe-slug" help:"Unique probe identifier" default:"" env:"PROBE_SLUG"`
		Region string `name:"probe-region" help:"Probe region label, optional: the dashboard takes region and operator from the probe public IP" default:"" env:"PROBE_REGION"`
		City   string `name:"probe-city" help:"Probe city label, optional" default:"" env:"PROBE_CITY"`
	} `embed:"" prefix:""`

	Version  VersionFlag `name:"version" help:"Print version information and quit"`
	RunOnce  bool        `name:"run-once" help:"Run one check cycle and exit" default:"false" env:"RUN_ONCE"`
	LogLevel string      `name:"log-level" help:"Log level (debug|info|warn|error|none)" default:"info" env:"LOG_LEVEL"`
}

func (c *CLI) Validate() error {
	if c.Web.Public && !c.Metrics.Protected {
		return fmt.Errorf("--web-public requires --metrics-protected to be enabled")
	}
	if strings.TrimSpace(c.Report.URL) != "" {
		if strings.TrimSpace(c.Report.Slug) == "" {
			return fmt.Errorf("PROBE_SLUG is required when REPORT_URL is set")
		}
		if strings.TrimSpace(c.Report.Token) == "" {
			return fmt.Errorf("REPORT_TOKEN is required when REPORT_URL is set")
		}
	}
	return nil
}

type VersionFlag string

func (v VersionFlag) Decode(ctx *kong.DecodeContext) error { return nil }
func (v VersionFlag) IsBool() bool                         { return true }
func (v VersionFlag) BeforeApply(app *kong.Kong, vars kong.Vars) error {
	fmt.Println("Xray Checker: A Prometheus exporter for monitoring Xray proxies")
	fmt.Printf("Version:\t %s\n", vars["version"])
	fmt.Printf("GitHub: https://github.com/kutovoys/xray-checker\n")
	app.Exit(0)
	return nil
}
