package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/client"
)

func hasLocalImageReference(images []image.Summary, ref string) bool {
	digestSuffix := ""
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		digestSuffix = ref[i:]
	}

	for _, image := range images {
		for _, tag := range image.RepoTags {
			if tag == ref {
				return true
			}
		}
		for _, digest := range image.RepoDigests {
			if digestSuffix != "" && strings.HasSuffix(digest, digestSuffix) {
				return true
			}
		}
	}
	return false
}

func TestHasLocalImageReference(t *testing.T) {
	const pinned = "mritd/shadowsocks@sha256:7b6d3b887eb2bf5de27bc164580653baff9f6b9e8a460baaf23e100ca0353405"
	if !hasLocalImageReference([]image.Summary{{RepoDigests: []string{"docker.io/" + pinned}}}, pinned) {
		t.Fatal("did not find the pinned image in RepoDigests")
	}
	if hasLocalImageReference([]image.Summary{{RepoDigests: []string{"docker.io/mritd/shadowsocks@sha256:0000000000000000000000000000000000000000000000000000000000000000"}}}, pinned) {
		t.Fatal("matched a different image digest")
	}
	if !hasLocalImageReference([]image.Summary{{RepoTags: []string{"mritd/shadowsocks:latest"}}}, "mritd/shadowsocks:latest") {
		t.Fatal("did not find a tagged image in RepoTags")
	}
}

func startContainer(cfg *container.Config, hostCfg *container.HostConfig, name string) (string, error) {
	c, err := client.New(client.FromEnv)
	if err != nil {
		return "", err
	}
	defer c.Close()

	if !isDarwin {
		hostCfg.NetworkMode = "host"
	}

	container, err := c.ContainerCreate(context.Background(), client.ContainerCreateOptions{
		Config:     cfg,
		HostConfig: hostCfg,
		Name:       name,
	})
	if err != nil {
		return "", err
	}

	if _, err = c.ContainerStart(context.Background(), container.ID, client.ContainerStartOptions{}); err != nil {
		return "", err
	}

	response, err := c.ContainerAttach(context.Background(), container.ID, client.ContainerAttachOptions{
		Stdout: true,
		Stderr: true,
		Logs:   true,
		Stream: true,
	})
	if err != nil {
		return "", err
	}

	go func() {
		response.Reader.WriteTo(os.Stderr)
	}()

	return container.ID, nil
}

func cleanContainer(id string) error {
	c, err := client.New(client.FromEnv)
	if err != nil {
		return err
	}
	defer c.Close()

	removeOpts := client.ContainerRemoveOptions{Force: true}
	_, err = c.ContainerRemove(context.Background(), id, removeOpts)
	return err
}
