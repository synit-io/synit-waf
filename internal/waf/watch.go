package waf

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

// WatchConfig watches the main config and tenant shards for changes.
func WatchConfig(ctx context.Context, registry *SafeWAFRegistry, path string, h *ProxyHandler) {
	watchConfig(ctx, registry, path, h, nil, fsnotify.NewWatcher)
}

func watchConfig(ctx context.Context, registry *SafeWAFRegistry, path string, h *ProxyHandler, ready chan<- struct{}, newWatcher func() (*fsnotify.Watcher, error)) {
	delay := 100 * time.Millisecond

	for ctx.Err() == nil {
		started := time.Now()
		err := watchOnce(ctx, registry, path, h, ready, newWatcher)
		ready = nil
		watcherHealthy.Set(0)
		configSynced.Set(0)
		if ctx.Err() != nil {
			return
		}
		ErrorLog.Errorf("Configuration watch interrupted: %v; retrying", err)

		if time.Since(started) > 30*time.Second {
			delay = 100 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(delay*2, 5*time.Second)
		}
	}
}

// Rebuild all watches after errors because events may have been lost.
func watchOnce(ctx context.Context, registry *SafeWAFRegistry, path string, h *ProxyHandler, ready chan<- struct{}, newWatcher func() (*fsnotify.Watcher, error)) error {
	defer func() {
		if ready != nil {
			close(ready)
		}
	}()
	watcher, err := newWatcher()
	if err != nil {
		return err
	}
	defer func() { _ = watcher.Close() }()
	mainPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	configDir := filepath.Dir(mainPath)
	tenantsDir := filepath.Join(configDir, "tenants.d")
	if err := watcher.Add(configDir); err != nil {
		return err
	}
	if info, err := os.Stat(tenantsDir); err == nil && info.IsDir() {
		if err := watcher.Add(tenantsDir); err != nil {
			return err
		}
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	watcherHealthy.Set(1)
	reconcile := func() {
		if err := registry.reload(ctx, mainPath, h); err != nil {
			configSynced.Set(0)
			if ctx.Err() == nil {
				ErrorLog.Errorf("Failed to reconcile configuration: %v", err)
			}
			return
		}
		configSynced.Set(1)
	}
	// Changes made between initial load and registration have no event.
	reconcile()
	if ready != nil {
		close(ready)
		ready = nil
	}
	var timer *time.Timer
	var timerC <-chan time.Time
	scheduleReload := func() {
		configSynced.Set(0)
		if timer == nil {
			timer = time.NewTimer(100 * time.Millisecond)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(100 * time.Millisecond)
		}
		timerC = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-watcher.Events:
			if !ok {
				return fsnotify.ErrClosed
			}
			eventPath, err := filepath.Abs(event.Name)
			if err != nil {
				continue
			}
			if eventPath == configDir && event.Op&(fsnotify.Remove|fsnotify.Rename) != 0 {
				return os.ErrNotExist
			}
			if eventPath == tenantsDir {
				if event.Op&fsnotify.Create != 0 {
					if err := watcher.Add(tenantsDir); err != nil {
						return err
					}
				}
				scheduleReload()
				continue
			}
			isMain := eventPath == mainPath
			isShard := filepath.Dir(eventPath) == tenantsDir &&
				(strings.HasSuffix(eventPath, ".yml") || strings.HasSuffix(eventPath, ".yaml"))
			if (isMain || isShard) && event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove) != 0 {
				scheduleReload()
			}
		case <-timerC:
			timerC = nil
			ErrorLog.Info("Configuration changed. Reloading...")
			reconcile()
		case err, ok := <-watcher.Errors:
			if !ok {
				return fsnotify.ErrClosed
			}
			return err
		}
	}
}
