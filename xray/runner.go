package xray

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"xray-checker/logger"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

type filteredLogHandler struct{}

func (h *filteredLogHandler) Handle(msg log.Message) {
	msgStr := msg.String()
	if strings.Contains(msgStr, "deprecated") {
		return
	}
	if strings.HasPrefix(msgStr, "[Warning]") {
		return
	}
	logger.Debug("xray: %s", msgStr)
}

func init() {
	log.RegisterHandler(&filteredLogHandler{})
}

type Runner struct {
	instance   *core.Instance
	configFile string
}

func NewRunner(configFile string) *Runner {
	return &Runner{
		configFile: configFile,
	}
}

func (r *Runner) Start() error {
	configBytes, err := os.ReadFile(r.configFile)
	if err != nil {
		return fmt.Errorf("error reading config file: %v", err)
	}

	xrayConfig, err := serial.DecodeJSONConfig(bytes.NewReader(configBytes))
	if err != nil {
		return fmt.Errorf("error decoding config: %v", err)
	}

	coreConfig, err := xrayConfig.Build()
	if err != nil {
		return fmt.Errorf("error building config: %v", err)
	}

	instance, err := core.New(coreConfig)
	if err != nil {
		shareLast() // не создался, а таблицу выходов уже занял
		return fmt.Errorf("error creating Xray instance: %v", err)
	}
	shareOutbounds(instance)

	if err := instance.Start(); err != nil {
		unshareOutbounds(instance)
		return fmt.Errorf("error starting Xray: %v", err)
	}

	r.instance = instance
	logger.Debug("Xray instance started")

	return nil
}

func (r *Runner) Stop() error {
	if r.instance != nil {
		unshareOutbounds(r.instance)
		err := r.instance.Close()
		r.instance = nil
		if err != nil {
			return fmt.Errorf("error stopping Xray: %v", err)
		}
		logger.Debug("Xray instance stopped")
	}
	return nil
}

// В xray-core таблица выходов для dialerProxy (фрагментация) — одна на процесс, её занимает xray,
// созданный последним. А их у нас два: основной и Lifetime. Без общей таблицы хосты с фрагментацией у
// первого не находят свой выход: соединение сразу рвётся (EOF), и все они «недоступны».
// Метки у двух xray разные (fragmentDialerTag).
var shared struct {
	sync.RWMutex
	instances []*core.Instance
}

type sharedOutbounds struct {
	outbound.Manager // всё, кроме GetHandler, — от xray, созданного последним
}

func (sharedOutbounds) GetHandler(tag string) outbound.Handler {
	shared.RLock()
	defer shared.RUnlock()
	for _, in := range shared.instances {
		if h := outboundsOf(in).GetHandler(tag); h != nil {
			return h
		}
	}
	return nil
}

func outboundsOf(in *core.Instance) outbound.Manager {
	return in.GetFeature(outbound.ManagerType()).(outbound.Manager)
}

func shareOutbounds(in *core.Instance) {
	shared.Lock()
	shared.instances = append(shared.instances, in)
	shared.Unlock()
	shareLast()
}

// shareLast — отдать таблицу последнему из работающих xray: после нового, остановленного и не созданного.
func shareLast() {
	shared.RLock()
	defer shared.RUnlock()
	if n := len(shared.instances); n > 0 {
		in := shared.instances[n-1]
		internet.InitSystemDialer(in.GetFeature(dns.ClientType()).(dns.Client), sharedOutbounds{outboundsOf(in)})
	}
}

func unshareOutbounds(in *core.Instance) {
	shared.Lock()
	shared.instances = slices.DeleteFunc(shared.instances, func(x *core.Instance) bool { return x == in })
	shared.Unlock()
	shareLast()
}
