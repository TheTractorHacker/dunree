package plugins

import (
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"

	"github.com/TheTractorHacker/dunree/mod/netutils"
	dunreePlugin "github.com/TheTractorHacker/dunree/mod/plugins/dunree_plugin"
)

const (
	RND_PORT_MIN = 5800
	RND_PORT_MAX = 6000
)

/*
Check if the folder contains a valid plugin in either one of the forms

1. Contain a file that have the same name as its parent directory, either executable or .exe on Windows
2. Contain a start.sh or start.bat file

Return the path of the plugin entry point if found
*/
func (m *Manager) GetPluginEntryPoint(folderpath string) (string, error) {
	info, err := os.Stat(folderpath)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("path is not a directory")
	}
	expectedBinaryPath := filepath.Join(folderpath, filepath.Base(folderpath))
	if runtime.GOOS == "windows" {
		expectedBinaryPath += ".exe"
	}

	if _, err := os.Stat(expectedBinaryPath); err == nil {
		return expectedBinaryPath, nil
	}

	if _, err := os.Stat(filepath.Join(folderpath, "start.sh")); err == nil {
		return filepath.Join(folderpath, "start.sh"), nil
	}

	if _, err := os.Stat(filepath.Join(folderpath, "start.bat")); err == nil {
		return filepath.Join(folderpath, "start.bat"), nil
	}

	return "", errors.New("no valid entry point found")
}

// Log logs a message with an optional error
func (m *Manager) Log(message string, err error) {
	m.Options.Logger.PrintAndLog("plugin-manager", message, err)
}

// A plugin is given its port before it listens on it, so asking whether the port is
// in use cannot see a plugin that is still starting. The ports handed out last are
// therefore remembered and not given out again.
const rememberedPorts = (RND_PORT_MAX - RND_PORT_MIN) / 2

var (
	recentPortsLock sync.Mutex
	recentPorts     []int
)

// getRandomPortNumber picks a free port between RND_PORT_MIN and RND_PORT_MAX
func getRandomPortNumber() int {
	recentPortsLock.Lock()
	defer recentPortsLock.Unlock()
	portNo := rand.Intn(RND_PORT_MAX-RND_PORT_MIN) + RND_PORT_MIN
	//Check if the port is already promised to another plugin or in use
	for slices.Contains(recentPorts, portNo) || netutils.CheckIfPortOccupied(portNo) {
		portNo = rand.Intn(RND_PORT_MAX-RND_PORT_MIN) + RND_PORT_MIN
	}
	recentPorts = append(recentPorts, portNo)
	if len(recentPorts) > rememberedPorts {
		recentPorts = recentPorts[1:]
	}
	return portNo
}

func validatePluginSpec(pluginSpec *dunreePlugin.IntroSpect) error {
	if pluginSpec.Name == "" {
		return errors.New("plugin name is empty")
	}
	if pluginSpec.Description == "" {
		return errors.New("plugin description is empty")
	}
	if pluginSpec.Author == "" {
		return errors.New("plugin author is empty")
	}
	if pluginSpec.UIPath == "" {
		return errors.New("plugin UI path is empty")
	}
	if pluginSpec.ID == "" {
		return errors.New("plugin ID is empty")
	}
	return nil
}
