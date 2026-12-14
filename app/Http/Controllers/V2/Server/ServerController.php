<?php

namespace App\Http\Controllers\V2\Server;

use App\Http\Controllers\Controller;
use App\Services\ServerService;
use Illuminate\Http\Request;
use App\Utils\Helper;

class ServerController extends Controller
{
    private $nodeInfo;
    private $nodeId;
    private $serverService;

    public function __construct(Request $request)
    {
        $token = $request->input('token');

        // token 为空（业务失败，不抛异常）
        if (empty($token)) {
            response()->json([
                'status' => 'fail',
                'message' => 'token is null'
            ], 200)->send();
            exit;
        }

        // token 错误
        if ($token !== config('v2board.server_token')) {
            response()->json([
                'status' => 'fail',
                'message' => 'token is error'
            ], 200)->send();
            exit;
        }

        $this->nodeId = $request->input('node_id');
        $this->serverService = new ServerService();
        $this->nodeInfo = $this->serverService->getServer($this->nodeId, "v2node");

        // 节点不存在
        if (!$this->nodeInfo) {
            response()->json([
                'status' => 'fail',
                'message' => 'server is not exist'
            ], 200)->send();
            exit;
        }
    }

    // 后端获取配置
    public function config(Request $request)
    {
        $response = [
            'host' => $this->nodeInfo->host,
            'listen_ip' => $this->nodeInfo->listen_ip,
            'port' => $this->nodeInfo->port,
            'server_port' => $this->nodeInfo->server_port,
            'network' => $this->nodeInfo->network,
            'network_settings' => $this->nodeInfo->network_settings,
            'trusted_x_forwarded_for'=> $this->nodeInfo->trusted_x_forwarded_for,
            'protocol' => $this->nodeInfo->protocol,
            'tls' => $this->nodeInfo->tls,
            'tls_settings' => $this->formatTlsSettingsForNode($this->nodeInfo->tls_settings),
            'encryption' => $this->nodeInfo->encryption,
            'encryption_settings' => $this->nodeInfo->encryption_settings,
            'flow' => $this->nodeInfo->flow,
            'cipher' => $this->nodeInfo->cipher,
            'congestion_control' => $this->nodeInfo->congestion_control,
            'zero_rtt_handshake' => $this->nodeInfo->zero_rtt_handshake ? true : false,
            'up_mbps' => $this->nodeInfo->up_mbps,
            'down_mbps' => $this->nodeInfo->down_mbps,
            'obfs' => $this->nodeInfo->obfs,
            'obfs_password' => $this->nodeInfo->obfs_password,
            'padding_scheme' => $this->nodeInfo->padding_scheme,
            'mieru_settings' => $this->formatMieruSettingsForNode()
        ];

        $serverKeyLength = Helper::getShadowsocks2022KeyLength($this->nodeInfo->cipher);
        if ($serverKeyLength) {
            $response['server_key'] = Helper::getServerKey($this->nodeInfo->created_at, $serverKeyLength);
        }

        if ($this->nodeInfo->up_mbps == 0 && $this->nodeInfo->down_mbps == 0) {
            $response['ignore_client_bandwidth'] = true;
        } else {
            $response['ignore_client_bandwidth'] = false;
        }

        $response['base_config'] = [
            'push_interval' => (int)config('v2board.server_push_interval', 60),
            'pull_interval' => (int)config('v2board.server_pull_interval', 60),
            'node_report_min_traffic' => (int)config('v2board.server_node_report_min_traffic', 0),
            'device_online_min_traffic' => (int)config('v2board.server_device_online_min_traffic', 0)
        ];

        if ($this->nodeInfo->protocol === 'naive') {
            $speedLimit = $this->nodeInfo->speed_limit !== null
                ? (int)$this->nodeInfo->speed_limit
                : (int)(config('v2board.server_naive_speed_limit') ?? 0);
            $autoTrafficGB = $this->nodeInfo->auto_speed_limit_traffic_gb !== null
                ? (float)$this->nodeInfo->auto_speed_limit_traffic_gb
                : (float)(config('v2board.server_naive_auto_speed_limit_traffic_gb') ?? 0);
            $autoSpeedMbps = $this->nodeInfo->auto_speed_limit_mbps !== null
                ? (int)$this->nodeInfo->auto_speed_limit_mbps
                : (int)(config('v2board.server_naive_auto_speed_limit_mbps') ?? 0);

            $response['speed_limit'] = max(0, $speedLimit);
            $response['auto_speed_limit'] = [
                'traffic_gb' => max(0.0, round($autoTrafficGB, 2)),
                'speed_limit' => max(0, $autoSpeedMbps),
            ];
        }

        if ($this->nodeInfo['route_id']) {
            $response['routes'] = $this->serverService->getRoutes($this->nodeInfo['route_id']);
        }

        $rsp = json_encode($response);
        $eTag = sha1($rsp);

        // 不使用 abort(304)，避免异常路径
        if (trim($request->header('If-None-Match'), '"') === $eTag) {
            return response('', 304)->header('ETag', "\"{$eTag}\"");
        }

        return response($response)->header('ETag', "\"{$eTag}\"");
    }

    private function formatTlsSettingsForNode($tlsSettings)
    {
        if (!is_array($tlsSettings)) {
            return $tlsSettings;
        }

        if (array_key_exists('reject_unknown_sni', $tlsSettings)) {
            $tlsSettings['reject_unknown_sni'] = (string)(int)$tlsSettings['reject_unknown_sni'];
        }

        return $tlsSettings;
    }

    private function formatMieruSettingsForNode()
    {
        if ($this->nodeInfo->protocol !== 'mieru') {
            return null;
        }

        $clientPort = (string)$this->nodeInfo->port;
        $portValue = (strpos($clientPort, '-') !== false || strpos($clientPort, ',') !== false)
            ? $clientPort
            : (string)$this->nodeInfo->server_port;
        $transport = strtoupper($this->nodeInfo->network ?: 'tcp');
        if (!in_array($transport, ['TCP', 'UDP'])) {
            $transport = 'TCP';
        }
        $portBindings = [];
        foreach (explode(',', $portValue) as $port) {
            $port = trim($port);
            if ($port === '') {
                continue;
            }

            $binding = ['protocol' => $transport];
            if (strpos($port, '-') !== false) {
                $binding['port_range'] = $port;
            } else {
                $binding['port'] = (int)$port;
            }
            $portBindings[] = $binding;
        }

        if (empty($portBindings)) {
            $portBindings[] = [
                'port' => (int)$this->nodeInfo->server_port,
                'protocol' => $transport
            ];
        }

        return [
            'protocol' => $transport,
            'port_bindings' => $portBindings,
            'mtu' => 1400,
            'logging_level' => 'INFO',
            'user_hint_is_mandatory' => false,
            'allow_private_ip' => false,
            'allow_loopback_ip' => false
        ];
    }
}
