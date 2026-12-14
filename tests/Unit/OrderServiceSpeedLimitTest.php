<?php

namespace Tests\Unit;

use App\Services\OrderService;
use PHPUnit\Framework\TestCase;

class OrderServiceSpeedLimitTest extends TestCase
{
    public function testResetTrafficPreservesManualSpeedLimit(): void
    {
        $this->assertSame(50, OrderService::resolveSpeedLimit(50, null, 'reset_price', 4));
        $this->assertSame(50, OrderService::resolveSpeedLimit(50, 200, 'reset_price', 4));
        $this->assertNull(OrderService::resolveSpeedLimit(null, 100, 'reset_price', 4));
    }

    public function testRenewalPreservesStricterManualSpeedLimit(): void
    {
        $this->assertSame(50, OrderService::resolveSpeedLimit(50, null, 'month_price', 2));
        $this->assertSame(50, OrderService::resolveSpeedLimit(50, 100, 'month_price', 2));
        $this->assertSame(30, OrderService::resolveSpeedLimit(50, 30, 'month_price', 2));
        $this->assertSame(100, OrderService::resolveSpeedLimit(null, 100, 'month_price', 2));
        $this->assertNull(OrderService::resolveSpeedLimit(null, null, 'month_price', 2));
    }

    public function testSameActiveOneTimeTopUpPreservesStricterManualSpeedLimit(): void
    {
        $this->assertSame(50, OrderService::resolveSpeedLimit(50, null, 'onetime_price', 1, true));
        $this->assertSame(50, OrderService::resolveSpeedLimit(50, 200, 'onetime_price', 1, true));
        $this->assertSame(20, OrderService::resolveSpeedLimit(50, 20, 'onetime_price', 1, true));
        $this->assertSame(100, OrderService::resolveSpeedLimit(null, 100, 'onetime_price', 1, true));
    }

    public function testNewPurchaseAndPlanChangeApplyTargetPlanSpeedLimit(): void
    {
        $this->assertNull(OrderService::resolveSpeedLimit(50, null, 'month_price', 3));
        $this->assertSame(200, OrderService::resolveSpeedLimit(50, 200, 'month_price', 3));
        $this->assertNull(OrderService::resolveSpeedLimit(50, null, 'month_price', 1));
        $this->assertSame(100, OrderService::resolveSpeedLimit(50, 100, 'onetime_price', 1, false));
    }
}
