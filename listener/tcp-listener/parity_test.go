package main

import (
	"encoding/json"
	"testing"

	"xuantong/sdk/beaconsdk"
	"xuantong/tcpproto"
)

// 本文件是「语义重复不漂移」的锁：tcpproto 为了让 go 1.20 的 beacon 能编译，
// 复制了 beaconsdk 的任务内容解析口径。两边一旦有人改了段数、分隔符或字段语义，
// 这里立刻变红——而不是等到实机联调时发现某类任务静默失败。

// TestParityTaskTypeConstants 校任务类型码与 beaconsdk 完全一致。
func TestParityTaskTypeConstants(t *testing.T) {
	pairs := []struct {
		ours  string
		their beaconsdk.TaskType
	}{
		{tcpproto.TaskExit, beaconsdk.TaskExit},
		{tcpproto.TaskSetSleep, beaconsdk.TaskSetSleep},
		{tcpproto.TaskCommand, beaconsdk.TaskCommand},
		{tcpproto.TaskProcessList, beaconsdk.TaskProcessList},
		{tcpproto.TaskProcessClone, beaconsdk.TaskClone},
		{tcpproto.TaskDirList, beaconsdk.TaskListDir},
		{tcpproto.TaskFileUpload, beaconsdk.TaskDeliver},
		{tcpproto.TaskFileDownload, beaconsdk.TaskExfil},
		{tcpproto.TaskFileDelete, beaconsdk.TaskDeleteFile},
		{tcpproto.TaskPluginLoad, beaconsdk.TaskLoadPlugin},
		{tcpproto.TaskCompress, beaconsdk.TaskCompress},
		{tcpproto.TaskProcessKill, beaconsdk.TaskKillProcess},
		{tcpproto.TaskPluginControl, beaconsdk.TaskPluginControl},
		{tcpproto.TaskRename, beaconsdk.TaskRename},
		{tcpproto.TaskMkdir, beaconsdk.TaskMakeDir},
		{tcpproto.TaskExecFile, beaconsdk.TaskExecFile},
		{tcpproto.TaskTerminal, beaconsdk.TaskTerminal},
		{tcpproto.TaskProcessInject, beaconsdk.TaskInject},
		{tcpproto.TaskPortForward, beaconsdk.TaskForward},
		{tcpproto.TaskRelayLink, beaconsdk.TaskRelayLink},
		{tcpproto.TaskRelayUnlink, beaconsdk.TaskRelayUnlink},
		{tcpproto.TaskLateralExec, beaconsdk.TaskLateralExec},
		{tcpproto.TaskTokenOps, beaconsdk.TaskTokenOps},
	}
	for _, p := range pairs {
		if p.ours != string(p.their) {
			t.Fatalf("任务类型码漂移：ours=%q theirs=%q", p.ours, p.their)
		}
	}
	if tcpproto.UnsupportedNotice != beaconsdk.UnsupportedNotice {
		t.Fatalf("未支持提示文案漂移：%q != %q", tcpproto.UnsupportedNotice, beaconsdk.UnsupportedNotice)
	}
}

// TestParityTaskParsers 对每组解析器喂同一批内容，逐字段比对结果与错误。
func TestParityTaskParsers(t *testing.T) {
	t.Run("0xA5", func(t *testing.T) {
		content := "10.0.0.1:8000|cred|a.exe|C:\\Temp|带管道"
		ours, oerr := tcpproto.ParseDeliver(content)
		theirs, terr := beaconsdk.ParseDeliver(content)
		assertSameErr(t, oerr, terr)
		if ours.Server != theirs.Server || ours.Credential != theirs.Credential ||
			ours.Filename != theirs.Filename || ours.TargetDir != theirs.TargetDir {
			t.Fatalf("0xA5 解析漂移：%+v vs %+v", ours, theirs)
		}
		bad := "only|two"
		_, oerr = tcpproto.ParseDeliver(bad)
		_, terr = beaconsdk.ParseDeliver(bad)
		assertSameErr(t, oerr, terr)
	})

	t.Run("0xA6", func(t *testing.T) {
		content := "10.0.0.1:8000|cred|/etc/passwd|extra"
		ours, oerr := tcpproto.ParseExfil(content)
		theirs, terr := beaconsdk.ParseExfil(content)
		assertSameErr(t, oerr, terr)
		if ours.Server != theirs.Server || ours.Credential != theirs.Credential || ours.TargetPath != theirs.TargetPath {
			t.Fatalf("0xA6 解析漂移：%+v vs %+v", ours, theirs)
		}
	})

	t.Run("0xA8", func(t *testing.T) {
		content := "srv|0123456789abcdef0123456789abcdef|bof|go|QUJD|REVG="
		ours, oerr := tcpproto.ParsePluginLoad(content)
		theirs, terr := beaconsdk.ParsePluginLoad(content)
		assertSameErr(t, oerr, terr)
		if ours.Server != theirs.Server || ours.Credential != theirs.Credential ||
			ours.FileType != theirs.FileType || ours.ExecMode != theirs.ExecMode || ours.Params != theirs.Params {
			t.Fatalf("0xA8 解析漂移：%+v vs %+v", ours, theirs)
		}
		if ours.Params != "QUJD|REVG=" {
			t.Fatalf("0xA8 参数段必须保留管道符：%q", ours.Params)
		}
	})

	t.Run("0xA3/0xB4", func(t *testing.T) {
		content := "srv|/pull/abc|cred|4242|sha256hex"
		ours, oerr := tcpproto.ParsePayloadFetch(content)
		theirs, terr := beaconsdk.ParsePayloadFetch(content)
		assertSameErr(t, oerr, terr)
		if ours.Server != theirs.Server || ours.Route != theirs.Route || ours.Credential != theirs.Credential ||
			ours.PID != theirs.PID || ours.SHA256 != theirs.SHA256 {
			t.Fatalf("0xA3/0xB4 解析漂移：%+v vs %+v", ours, theirs)
		}
		op, oe := ours.PIDInt()
		tp, te := theirs.PIDInt()
		assertSameErr(t, oe, te)
		if op != tp {
			t.Fatalf("PID 解析漂移：%d vs %d", op, tp)
		}
	})

	t.Run("0xB2", func(t *testing.T) {
		content := `C:\a.exe|arg1 arg2`
		ours, oerr := tcpproto.ParseExecFile(content)
		theirs, terr := beaconsdk.ParseExecFile(content)
		assertSameErr(t, oerr, terr)
		if ours.Path != theirs.Path || ours.Args != theirs.Args {
			t.Fatalf("0xB2 解析漂移：%+v vs %+v", ours, theirs)
		}
	})

	t.Run("0xA9", func(t *testing.T) {
		content := "/tmp/a,/tmp/a.zip"
		ours, oerr := tcpproto.ParseCompress(content)
		theirs, terr := beaconsdk.ParseCompress(content)
		assertSameErr(t, oerr, terr)
		if ours.Path != theirs.Path || ours.NewName != theirs.NewName {
			t.Fatalf("0xA9 解析漂移：%+v vs %+v", ours, theirs)
		}
	})

	t.Run("0xB0", func(t *testing.T) {
		content := "/tmp/a,/tmp/b"
		ours, oerr := tcpproto.ParseRename(content)
		theirs, terr := beaconsdk.ParseRename(content)
		assertSameErr(t, oerr, terr)
		if ours.Path != theirs.Path || ours.NewPath != theirs.NewPath {
			t.Fatalf("0xB0 解析漂移：%+v vs %+v", ours, theirs)
		}
	})

	t.Run("0x002", func(t *testing.T) {
		for _, content := range []string{"30", " 7 ", "0", "abc", ""} {
			ov, oerr := tcpproto.SleepSeconds(content)
			tv, terr := beaconsdk.ParseSleepSeconds(content)
			assertSameErr(t, oerr, terr)
			if ov != tv {
				t.Fatalf("0x002 解析漂移（%q）：%d vs %d", content, ov, tv)
			}
		}
	})

	t.Run("0xAA", func(t *testing.T) {
		for _, content := range []string{"4242", "0", "-1", "x"} {
			ov, oerr := tcpproto.PID(content)
			tv, terr := beaconsdk.ParsePID(content)
			assertSameErr(t, oerr, terr)
			if ov != tv {
				t.Fatalf("0xAA 解析漂移（%q）：%d vs %d", content, ov, tv)
			}
		}
	})

	t.Run("0xAB", func(t *testing.T) {
		for _, content := range []string{"list", "kill|3", "kill", "kill|x", "list|extra", "nope"} {
			ours, oerr := tcpproto.ParsePluginControl(content)
			theirs, terr := beaconsdk.ParsePluginControl(content)
			assertSameErr(t, oerr, terr)
			if ours.Action != theirs.Action || ours.Plugin != theirs.Plugin {
				t.Fatalf("0xAB 解析漂移（%q）：%+v vs %+v", content, ours, theirs)
			}
		}
	})

	t.Run("0xB5", func(t *testing.T) {
		for _, content := range []string{
			"ws://h/ctl|0123456789abcdef|10.0.0.5:445|fwd-1|port|direct",
			"ws://h/ctl|0123456789abcdef|-|fwd-2|socks5|lateral",
			"ws://h/ctl|0123456789abcdef|10.0.0.5:445|fwd-3",
			"ws://h/ctl|0123456789abcdef|t|fwd-4||lateral",
			"ws://h/ctl|key|t|id|bogus|direct",
			"bad|content",
		} {
			ours, oerr := tcpproto.ParseForward(content)
			theirs, terr := beaconsdk.ParseForward(content)
			assertSameErr(t, oerr, terr)
			if oerr != nil {
				continue
			}
			if ours.ControlWS != theirs.ControlWS || ours.ForwardKey != theirs.ForwardKey ||
				ours.Target != theirs.Target || ours.ForwardID != theirs.ForwardID ||
				ours.Mode != theirs.Mode || ours.Transport != theirs.Transport {
				t.Fatalf("0xB5 解析漂移（%q）：\nours  =%+v\ntheirs=%+v", content, ours, theirs)
			}
		}
		for _, frame := range []string{
			"open|tok1|0123456789abcdef0123456789abcdef",
			"open|tok2|0123456789abcdef0123456789abcdef|3",
			"open|tok3|0123456789abcdef0123456789abcdef|10.0.0.9:3389",
			"open|tok4|0123456789abcdef0123456789abcdef|10.0.0.9:3389|3",
			"open|",
			"nope",
		} {
			for _, mode := range []string{tcpproto.ForwardModePort, tcpproto.ForwardModeSOCKS5} {
				ours, oerr := tcpproto.ParseForwardOpen(frame, mode)
				theirs, terr := beaconsdk.ParseForwardOpen(frame, mode)
				assertSameErr(t, oerr, terr)
				if oerr != nil {
					continue
				}
				if ours.Token != theirs.Token || ours.StreamKey != theirs.StreamKey ||
					ours.Target != theirs.Target || ours.CipherVer != theirs.CipherVer {
					t.Fatalf("0xB5 open 帧解析漂移（%q/%s）：%+v vs %+v", frame, mode, ours, theirs)
				}
			}
		}
	})
}

// TestParityHostInfoJSON 校主机信息 JSON 字段与 beaconsdk.HostInfo 完全同形：
// 用同一份 JSON 反序列化，两边逐字段比对（字段名或 tag 写错会在这里暴露）。
func TestParityHostInfoJSON(t *testing.T) {
	raw := []byte(`{
		"id":"h1","hostname":"WIN7","username":"admin","os_version":"Windows 7 SP1",
		"os_type":"windows","cpu":"amd64","local_ip":"10.0.0.5","remote_ip":"203.0.113.35",
		"code_type":"x64","sleep_time":"5","alive_time":1730000000,"remark":"测试机",
		"current_process":"4242","caps":"proc_list_v2,proc_kill_v1","beacon_id":"h1",
		"jitter_percent":20
	}`)
	theirs, err := beaconsdkJSON(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := tcpproto.ParseHostInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ours.ID != theirs.Id || ours.Hostname != theirs.Hostname || ours.Username != theirs.Username ||
		ours.OsVersion != theirs.OsVersion || ours.OsType != theirs.OsType || ours.Cpu != theirs.Cpu ||
		ours.LocalIP != theirs.LocalIp || ours.RemoteIP != theirs.RemoteIp || ours.CodeType != theirs.CodeType ||
		ours.SleepTime != theirs.SleepTime || ours.AliveTime != theirs.AliveTime || ours.Remark != theirs.Remark ||
		ours.CurrentProcess != theirs.Current_Process || ours.Caps != theirs.Caps ||
		ours.BeaconID != theirs.BeaconId || ours.JitterPercent != theirs.JitterPercent {
		t.Fatalf("主机信息字段漂移：\nours  =%+v\ntheirs=%+v", ours, theirs)
	}
	// 反向：tcpproto.HostInfo 序列化后必须能被 beaconsdk.HostInfo 原样读回。
	encoded, err := tcpproto.MarshalHostInfo(ours)
	if err != nil {
		t.Fatal(err)
	}
	back, err := beaconsdkJSON(t, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if back.BeaconId != "h1" || back.Current_Process != "4242" || back.JitterPercent != 20 {
		t.Fatalf("反向序列化漂移：%+v", back)
	}
}

// TestParityResultEnvelope 校结果信封的 JSON 形状与 beaconsdk.Result 一致
// （监听器侧只用二进制，但诊断工具与文档都在用 JSON 形状）。
func TestParityResultEnvelope(t *testing.T) {
	raw := []byte(`{"id":"t1","time":1730000000123456789,"result":"ok","sleep":30}`)
	var theirs beaconsdk.Result
	if err := json.Unmarshal(raw, &theirs); err != nil {
		t.Fatal(err)
	}
	if theirs.ID != "t1" || theirs.Time != 1730000000123456789 || theirs.Sleep != 30 {
		t.Fatalf("结果信封字段不符：%+v", theirs)
	}
}

// beaconsdkJSON 用 SDK 的模型反序列化主机信息。
func beaconsdkJSON(t *testing.T, raw []byte) (beaconsdk.HostInfo, error) {
	t.Helper()
	var h beaconsdk.HostInfo
	err := json.Unmarshal(raw, &h)
	return h, err
}

// assertSameErr 断言两边「都成功」或「都失败」（不比较错误文案）。
func assertSameErr(t *testing.T, ours, theirs error) {
	t.Helper()
	if (ours == nil) != (theirs == nil) {
		t.Fatalf("错误语义漂移：ours=%v theirs=%v", ours, theirs)
	}
}
