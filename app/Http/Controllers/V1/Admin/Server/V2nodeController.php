<?php

namespace App\Http\Controllers\V1\Admin\Server;

use App\Http\Controllers\Controller;
use App\Models\ServerV2node;
use Illuminate\Http\Request;
use ParagonIE_Sodium_Compat as SodiumCompat;
use App\Utils\Helper;

class V2nodeController extends Controller
{
    public function save(Request $request)
    {
        $params = $request->validate([
            'group_id' => 'required',
            'route_id' => 'nullable|array',
            'name' => 'required',
            'parent_id' => 'nullable|integer',
            'host' => 'required',
            'listen_ip' => 'nullable',
            'port' => 'required',
            'server_port' => 'required',
            'protocol' => 'required|in:shadowsocks,shadowtls,vmess,vless,trojan,tuic,hysteria2,anytls,naive,mieru,sudoku',
            'tls' => 'required|in:0,1,2',
            'tls_settings' => 'nullable|array',
            'flow' => 'nullable|in:xtls-rprx-vision',
            'network' => 'required|string',
            'network_settings' => 'nullable|array',
            'trusted_x_forwarded_for' => 'nullable|array',
            'encryption' => 'nullable',
            'encryption_settings' => 'nullable|array',
            'disable_sni' => 'required|in:0,1',
            'udp_relay_mode' => 'nullable',
            'zero_rtt_handshake' => 'required|in:0,1',
            'congestion_control' => 'nullable',
            'cipher' => 'nullable',
            'up_mbps' => 'nullable|numeric',
            'down_mbps' => 'nullable|numeric',
            'speed_limit' => 'nullable|integer|min:0',
            'auto_speed_limit_traffic_gb' => 'nullable|numeric|min:0',
            'auto_speed_limit_mbps' => 'nullable|integer|min:0',
            'obfs' => 'nullable',
            'obfs_password' => 'nullable',
            'padding_scheme' => 'nullable',
            'tags' => 'nullable|array',
            'rate' => 'required',
            'show' => 'nullable|in:0,1',
            'sort' => 'nullable'
        ]);
        $server = null;
        if ($request->input('id')) {
            $server = ServerV2node::find($request->input('id'));
            if (!$server) {
                abort(500, '服务器不存在');
            }
        }
        if ($params['protocol'] == 'anytls' && $params['tls'] === 0) {
            $params['tls'] = 1;
        }
        if (in_array($params['protocol'], ['hysteria2', 'trojan', 'tuic', 'naive'])) {
            $params['tls'] = 1;
        }
        if ($params['protocol'] === 'mieru') {
            $params['tls'] = 0;
            $params['tls_settings'] = null;
            if (!in_array($params['network'], ['tcp', 'udp'])) {
                abort(422, 'Invalid mieru transport mode');
            }
            $params['network_settings'] = null;
            $params['flow'] = null;
            $params['encryption'] = null;
            $params['encryption_settings'] = null;
            $params['disable_sni'] = 0;
            $params['udp_relay_mode'] = null;
            $params['zero_rtt_handshake'] = 0;
            $params['congestion_control'] = null;
            $params['cipher'] = null;
            $params['up_mbps'] = 0;
            $params['down_mbps'] = 0;
            $params['obfs'] = null;
            $params['obfs_password'] = null;
            $params['padding_scheme'] = null;
        }
        if ($params['protocol'] === 'sudoku') {
            $params['tls'] = 0;
            $params['tls_settings'] = null;
            $params['network'] = 'tcp';
            $params['network_settings'] = null;
            $params['flow'] = null;
            $params['encryption'] = null;
            $params['encryption_settings'] = Helper::normalizeSudokuSettings($params['encryption_settings'] ?? [], true);
            if (empty($params['encryption_settings']['master_private_key']) && empty($params['encryption_settings']['master_public_key'])) {
                abort(422, 'Sudoku master_public_key or master_private_key is required');
            }
            if (!empty($params['encryption_settings']['master_private_key']) && !preg_match('/^[0-9a-f]{64}$/i', $params['encryption_settings']['master_private_key'])) {
                abort(422, 'Invalid sudoku master_private_key');
            }
            if (!empty($params['encryption_settings']['master_public_key']) && !preg_match('/^[0-9a-f]{64}$/i', $params['encryption_settings']['master_public_key'])) {
                abort(422, 'Invalid sudoku master_public_key');
            }
            $params['disable_sni'] = 0;
            $params['udp_relay_mode'] = null;
            $params['zero_rtt_handshake'] = 0;
            $params['congestion_control'] = null;
            $params['cipher'] = null;
            $params['up_mbps'] = 0;
            $params['down_mbps'] = 0;
            $params['obfs'] = null;
            $params['obfs_password'] = null;
            $params['padding_scheme'] = null;
        }
        if ($params['protocol'] === 'shadowtls') {
            $params['tls'] = 1;
            $shadowtlsSettings = is_array($params['tls_settings'] ?? null) ? $params['tls_settings'] : [];
            $params['tls_settings'] = [
                'server_name' => $shadowtlsSettings['server_name'] ?? $shadowtlsSettings['serverName'] ?? $params['host']
            ];
            foreach (['handshake_server', 'handshake_port', 'strict_mode', 'wildcard_sni', 'allow_insecure'] as $shadowtlsKey) {
                if (array_key_exists($shadowtlsKey, $shadowtlsSettings)) {
                    $params['tls_settings'][$shadowtlsKey] = $shadowtlsSettings[$shadowtlsKey];
                }
            }
            $params['network'] = 'tcp';
            $params['network_settings'] = null;
            $params['flow'] = null;
            $params['encryption'] = null;
            $params['encryption_settings'] = null;
            $params['disable_sni'] = 0;
            $params['udp_relay_mode'] = null;
            $params['zero_rtt_handshake'] = 0;
            $params['congestion_control'] = null;
            $params['cipher'] = !empty($params['cipher']) ? $params['cipher'] : '2022-blake3-aes-128-gcm';
            $params['up_mbps'] = 0;
            $params['down_mbps'] = 0;
            $params['obfs'] = null;
            $params['obfs_password'] = null;
            $params['padding_scheme'] = null;
        }
        if (!in_array($params['protocol'], ['mieru', 'sudoku', 'shadowtls']) && !in_array($params['network'], ['tcp', 'ws', 'grpc', 'http', 'httpupgrade', 'xhttp'])) {
            abort(422, 'Invalid transport protocol');
        }
        if ($params['protocol'] === 'naive') {
            $params['network'] = 'tcp';
            $params['network_settings'] = null;
            $params['flow'] = null;
            $params['encryption'] = null;
            $params['encryption_settings'] = null;
            $params['disable_sni'] = 0;
            $params['udp_relay_mode'] = null;
            $params['zero_rtt_handshake'] = 0;
            $params['congestion_control'] = null;
            $params['cipher'] = null;
            $params['up_mbps'] = 0;
            $params['down_mbps'] = 0;
            $params['obfs'] = null;
            $params['obfs_password'] = null;
            $params['padding_scheme'] = null;
            $params['speed_limit'] = ($params['speed_limit'] ?? null) === null || $params['speed_limit'] === ''
                ? null
                : (int)$params['speed_limit'];
            $params['auto_speed_limit_traffic_gb'] = ($params['auto_speed_limit_traffic_gb'] ?? null) === null || $params['auto_speed_limit_traffic_gb'] === ''
                ? null
                : round((float)$params['auto_speed_limit_traffic_gb'], 2);
            $params['auto_speed_limit_mbps'] = ($params['auto_speed_limit_mbps'] ?? null) === null || $params['auto_speed_limit_mbps'] === ''
                ? null
                : (int)$params['auto_speed_limit_mbps'];
        } else {
            $params['speed_limit'] = null;
            $params['auto_speed_limit_traffic_gb'] = null;
            $params['auto_speed_limit_mbps'] = null;
        }
        if (isset($params['tls']) && (int)$params['tls'] === 2) {
            $keyPair = SodiumCompat::crypto_box_keypair();
            $params['tls_settings'] = $params['tls_settings'] ?? [];
            if (!isset($params['tls_settings']['public_key'])) {
                $params['tls_settings']['public_key'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_publickey($keyPair));
            }
            if (!isset($params['tls_settings']['private_key'])) {
                $params['tls_settings']['private_key'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_secretkey($keyPair));
            }
            if (!isset($params['tls_settings']['short_id'])) {
                $params['tls_settings']['short_id'] = substr(sha1($params['tls_settings']['private_key']), 0, 8);
            }
            if (!isset($params['tls_settings']['server_port'])) {
                $params['tls_settings']['server_port'] = "443";
            }
        }
        if (isset($params['tls_settings']) && !empty($params['tls_settings']['ech']) && $params['tls_settings']['ech'] === 'custom') {
            if (empty($params['tls_settings']['ech_server_name'])) {
                $params['tls_settings']['ech'] = '';
            } else {
                $outerSni = $params['tls_settings']['ech_server_name'];
                if (empty($params['tls_settings']['ech_key']) || empty($params['tls_settings']['ech_config'])) {
                    $echPair = Helper::generateEchKeyPair($outerSni);
                    if (empty($params['tls_settings']['ech_key'])) {
                        $params['tls_settings']['ech_key'] = $echPair['ech_key'];
                    }
                    if (empty($params['tls_settings']['ech_config'])) {
                        $params['tls_settings']['ech_config'] = $echPair['ech_config'];
                    }
                }
            }
        }
        if (isset($params['tls_settings']) && is_array($params['tls_settings'])) {
            foreach (['reject_unknown_sni', 'allow_insecure'] as $tlsFlagKey) {
                if (!array_key_exists($tlsFlagKey, $params['tls_settings'])) {
                    continue;
                }
                $rawTlsFlagValue = $params['tls_settings'][$tlsFlagKey];
                $normalizedTlsFlagValue = filter_var($rawTlsFlagValue, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
                if ($normalizedTlsFlagValue !== null) {
                    $params['tls_settings'][$tlsFlagKey] = $normalizedTlsFlagValue ? 1 : 0;
                    continue;
                }
                $params['tls_settings'][$tlsFlagKey] = (int) $rawTlsFlagValue;
            }
        }

        if ((int)$params['tls'] === 1 && !empty($params['tls_settings']['cert_mode']) && $params['tls_settings']['cert_mode'] === 'remote') {
            if (empty($params['tls_settings']['tls_cert']) || empty($params['tls_settings']['tls_key'])) {
                $savedTlsSettings = $server ? $server->tls_settings : null;
                if (!empty($savedTlsSettings['tls_cert']) && !empty($savedTlsSettings['tls_key'])) {
                    $params['tls_settings']['tls_cert'] = $savedTlsSettings['tls_cert'];
                    $params['tls_settings']['tls_key'] = $savedTlsSettings['tls_key'];
                    if (!empty($savedTlsSettings['pinned_peer_cert_sha256'])) {
                        $params['tls_settings']['pinned_peer_cert_sha256'] = $savedTlsSettings['pinned_peer_cert_sha256'];
                    }
                }
            }
            if (empty($params['tls_settings']['tls_cert']) || empty($params['tls_settings']['tls_key'])) {
                $sni = $params['tls_settings']['server_name'] ?? 'example.com';
                $key = openssl_pkey_new([
                    "private_key_type" => OPENSSL_KEYTYPE_EC,
                    "curve_name" => "prime256v1"
                ]);
                if ($key === false) {
                    abort(500, '创建失败');
                }

                $csr = openssl_csr_new([
                    'commonName' => $sni
                ], $key, [
                    'digest_alg' => 'sha256'
                ]);

                if ($csr === false) {
                    abort(500, '创建失败');
                }

                $cert = openssl_csr_sign(
                    $csr,
                    null,
                    $key,
                    3650,
                    [
                        'digest_alg' => 'sha256'
                    ]
                );

                if ($cert === false) {
                    abort(500, '创建失败');
                }

                if (!openssl_pkey_export($key, $tlsKey)) {
                    abort(500, '创建失败');
                }

                if (!openssl_x509_export($cert, $tlsCert)) {
                    abort(500, '创建失败');
                }

                $certDer = base64_decode(
                    preg_replace(
                        '/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/',
                        '',
                        $tlsCert
                    ),
                    true
                );

                if ($certDer === false) {
                    abort(500, '创建失败');
                }

                $tlsPin = hash('sha256', $certDer);
                $params['tls_settings']['tls_cert'] = $tlsCert;
                $params['tls_settings']['tls_key'] = $tlsKey;
                $params['tls_settings']['pinned_peer_cert_sha256'] = $tlsPin;
            }
        }
        if (isset($params['network_settings'])) {
            $ns = $params['network_settings'];
            if (isset($ns['acceptProxyProtocol'])) {
                $ns['acceptProxyProtocol'] = filter_var($ns['acceptProxyProtocol'], FILTER_VALIDATE_BOOLEAN);
            }
            $params['network_settings'] = $ns;
        }
        if ($params['network'] != 'tcp' && isset($params['encryption']) && $params['encryption'] != 'mlkem768x25519plus') {
            $params['flow'] = null;
        }
        if ($params['network'] == 'xhttp' && isset($params['network_settings'])) {
            $ns = $params['network_settings'];
            if (isset($ns['extra']) && is_array($ns['extra'])) {
                $extra = $ns['extra'];
                if (isset($extra['xPaddingObfsMode'])) {
                    $extra['xPaddingObfsMode'] = filter_var($extra['xPaddingObfsMode'], FILTER_VALIDATE_BOOLEAN);
                }
                if (isset($extra['noGRPCHeader'])) {
                    $extra['noGRPCHeader'] = filter_var($extra['noGRPCHeader'], FILTER_VALIDATE_BOOLEAN);
                }
                if (isset($extra['noSSEHeader'])) {
                    $extra['noSSEHeader'] = filter_var($extra['noSSEHeader'], FILTER_VALIDATE_BOOLEAN);
                }
                if (isset($extra['scMaxBufferedPosts'])) {
                    $extra['scMaxBufferedPosts'] = (int)$extra['scMaxBufferedPosts'];
                }
                if (isset($extra['xmux']) && is_array($extra['xmux'])) {
                    $xmux = $extra['xmux'];
                    if (isset($xmux['hKeepAlivePeriod'])) {
                        $xmux['hKeepAlivePeriod'] = (int)$xmux['hKeepAlivePeriod'];
                    }
                    $extra['xmux'] = $xmux;
                }
                if (isset($extra['downloadSettings']) && is_array($extra['downloadSettings'])) {
                    $downloadSettings = $extra['downloadSettings'];
                    if (isset($downloadSettings['port'])) {
                        $downloadSettings['port'] = (int)$downloadSettings['port'];
                    }
                    $extra['downloadSettings'] = $downloadSettings;
                }
                $ns['extra'] = $extra;
            }
            $params['network_settings'] = $ns;
        }
        if (isset($params['encryption']) && $params['encryption'] == 'mlkem768x25519plus') {
            $keyPair = SodiumCompat::crypto_box_keypair();
            $params['encryption_settings'] = $params['encryption_settings'] ?? [];
            if (!isset($params['encryption_settings']['mode'])) {
                $params['encryption_settings']['mode'] = 'native';
            }
            if (isset($params['encryption_settings']['rtt'])) {
                if ($params['encryption_settings']['rtt'] == '1rtt') {
                    $params['encryption_settings']['ticket'] = '0s';
                }
            } else {
                $params['encryption_settings']['rtt'] = '0rtt';
                $params['encryption_settings']['ticket'] = '600s';
            }
            if (!isset($params['encryption_settings']['private_key'])) {
                $params['encryption_settings']['private_key'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_secretkey($keyPair));
            }
            if (!isset($params['encryption_settings']['password'])) {
                $params['encryption_settings']['password'] = Helper::base64EncodeUrlSafe(SodiumCompat::crypto_box_publickey($keyPair));
            }
        }

        if (isset($params['padding_scheme'])) {
            $params['padding_scheme'] = json_decode($params['padding_scheme']);
        }

        if (!isset($params['up_mbps'])) {
            $params['up_mbps'] = 0;
        }
        if (!isset($params['down_mbps'])) {
            $params['down_mbps'] = 0;
        }

        if (isset($params['obfs'])) {
            if (!isset($params['obfs_password']))  $params['obfs_password'] = Helper::getServerKey($request->input('created_at'), 16);
        } else {
            $params['obfs_password'] = null;
        }

        if ($params['protocol'] == 'shadowsocks' && !isset($params['cipher'])) {
            $params['cipher'] = 'aes-128-gcm';
        }
        if($params['protocol'] == 'shadowtls' && empty($params['cipher'])) {
            $params['cipher'] = '2022-blake3-aes-128-gcm';
        }

        if ($server) {
            try {
                $server->update($params);
            } catch (\Exception $e) {
                abort(500, '保存失败');
            }
            return response([
                'data' => true
            ]);
        }

        if (!ServerV2node::create($params)) {
            abort(500, '创建失败');
        }
        return response([
            'data' => true
        ]);
    }

    public function drop(Request $request)
    {
        if ($request->input('id')) {
            $server = ServerV2node::find($request->input('id'));
            if (!$server) {
                abort(500, '节点ID不存在');
            }
        }
        return response([
            'data' => $server->delete()
        ]);
    }

    public function update(Request $request)
    {
        $params = $request->validate([
            'show' => 'nullable|in:0,1',
        ]);

        $server = ServerV2node::find($request->input('id'));

        if (!$server) {
            abort(500, '该服务器不存在');
        }
        try {
            $server->update($params);
        } catch (\Exception $e) {
            abort(500, '保存失败');
        }
        return response([
            'data' => true
        ]);
    }

    public function copy(Request $request)
    {
        $server = ServerV2node::find($request->input('id'));
        $server->show = 0;
        if (!$server) {
            abort(500, '服务器不存在');
        }
        if (!ServerV2node::create($server->toArray())) {
            abort(500, '复制失败');
        }

        return response([
            'data' => true
        ]);
    }
}
