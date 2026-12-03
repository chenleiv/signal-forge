import { TestBed, ComponentFixture } from '@angular/core/testing';
import { signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { RulesComponent } from './rules.component';
import { ThreatStoreService } from '../../core/services/threat-store.service';
import { AuthService } from '../../core/services/auth';
import { CurrentUser, IP_EQUALS_MESSAGE, checkRuleBody, isIpAddress, ruleConditionProblem } from '../../core/auth/permissions';
import { DetectionRule } from '../../shared/models/threat.models';

/** `ip =` is an exact match, so it needs one IP address (the server answers
 *  422 otherwise, backend/tests/test_rule_ip_equals.py). The stored
 *  "Malware Indicator" rule compared ip = 192.168.0.0/16 and never fired. */

describe('isIpAddress and ruleConditionProblem (mirror of schemas._is_ip_address)', () => {
  it.each(['203.0.113.7', '0.0.0.0', '255.255.255.255', '2001:db8::1', '::1', '::ffff:192.0.2.1', '2001:DB8:0:0:0:0:0:1'])(
    'accepts %s', v => expect(isIpAddress(v)).toBe(true));

  it.each([
    '192.168.0.0/16', '192.168.', '192.168.1', '10.0.0.256', '01.2.3.4', ' 1.2.3.4', '1.2.3.4 ',
    '', 'evil.example', '2001:db8::1/64', '[::1]', 'fe80::1%eth0', '1:2:3:4:5:6:7:8:9', 'gggg::1',
  ])('refuses %j', v => expect(isIpAddress(v)).toBe(false));

  it('refuses a number', () => expect(isIpAddress(3232235520)).toBe(false));

  it('applies only to ip with =', () => {
    expect(ruleConditionProblem({ field: 'ip', operator: '=', value: '192.168.0.0/16' })).toBe(IP_EQUALS_MESSAGE);
    expect(ruleConditionProblem({ field: 'ip', operator: '=', value: '203.0.113.7' })).toBeNull();
    expect(ruleConditionProblem({ field: 'ip', operator: 'contains', value: '192.168.' })).toBeNull();
    expect(ruleConditionProblem({ field: 'region', operator: '=', value: 'RU' })).toBeNull();
  });

  it('checkRuleBody gives a 422 for the first bad condition, and allows the rest', () => {
    expect(checkRuleBody({ conditions: [{ field: 'score', operator: '>', value: 5 }, { field: 'ip', operator: '=', value: '10.0.0.0/8' }] }))
      .toEqual({ allowed: false, reason: IP_EQUALS_MESSAGE, status: 422 });
    expect(checkRuleBody({ conditions: [{ field: 'ip', operator: '=', value: '203.0.113.7' }] })).toEqual({ allowed: true });
    expect(checkRuleBody({ enabled: false })).toEqual({ allowed: true });
  });
});

describe('RulesComponent: ip = needs one address', () => {
  const RULE = {
    id: 'r1', name: 'Malware Indicator', enabled: true, logic: 'AND',
    conditions: [{ field: 'ip', operator: '=', value: '192.168.0.0/16' }], actions: ['alert'],
    match_count: 0, created_at: '2026-09-26T10:00:00Z',
  } as DetectionRule;
  let store: {
    getRules: ReturnType<typeof vi.fn>; createRule: ReturnType<typeof vi.fn>;
    updateRule: ReturnType<typeof vi.fn>; deleteRule: ReturnType<typeof vi.fn>;
  };
  let fixture: ComponentFixture<RulesComponent>;
  let el: HTMLElement;

  beforeEach(() => {
    store = {
      getRules: vi.fn(() => of([RULE])),
      createRule: vi.fn(() => of(RULE)),
      updateRule: vi.fn(() => of(RULE)),
      deleteRule: vi.fn(() => of(void 0)),
    };
    TestBed.configureTestingModule({
      imports: [RulesComponent],
      providers: [
        { provide: ThreatStoreService, useValue: store },
        { provide: AuthService, useValue: { currentUser: signal<CurrentUser>({ username: 'admin', display_name: 'Sarah Kim', role: 'admin' }) } },
      ],
    });
    fixture = TestBed.createComponent(RulesComponent);
    fixture.detectChanges();
    el = fixture.nativeElement as HTMLElement;
  });

  const save = () => el.querySelector<HTMLButtonElement>('.btn-save')!;
  const valueInput = () => el.querySelector<HTMLInputElement>('.cond-input')!;
  const type = (value: string) => {
    valueInput().value = value;
    valueInput().dispatchEvent(new Event('input'));
    fixture.detectChanges();
  };

  it('opening the stored range rule shows why, marks the field and keeps Save off', () => {
    fixture.componentInstance.selectRule(RULE);
    fixture.detectChanges();
    const error = el.querySelector('.cond-error')!;
    expect(error.textContent!.trim()).toBe(IP_EQUALS_MESSAGE);
    expect(error.getAttribute('role')).toBe('alert');
    expect(valueInput().getAttribute('aria-invalid')).toBe('true');
    expect(valueInput().getAttribute('aria-describedby')).toBe(error.id);
    expect(save().disabled).toBe(true);
    save().click();
    expect(store.updateRule).not.toHaveBeenCalled();
  });

  it('one address clears the message and saves', () => {
    fixture.componentInstance.selectRule(RULE);
    fixture.detectChanges();
    type('203.0.113.7');
    expect(el.querySelector('.cond-error')).toBeNull();
    expect(valueInput().getAttribute('aria-invalid')).toBeNull();
    expect(save().disabled).toBe(false);
    save().click();
    expect(store.updateRule).toHaveBeenCalledWith('r1', expect.objectContaining({
      conditions: [{ field: 'ip', operator: '=', value: '203.0.113.7' }],
    }));
  });

  it('contains accepts part of an address', () => {
    fixture.componentInstance.selectRule(RULE);
    fixture.detectChanges();
    fixture.componentInstance.updateConditionOp(0, 'contains');
    fixture.detectChanges();
    type('192.168.');
    expect(el.querySelector('.cond-error')).toBeNull();
    expect(save().disabled).toBe(false);
  });

  it('an empty ip = value shows no message yet, but Save stays off', () => {
    fixture.componentInstance.newRule();
    fixture.detectChanges();
    fixture.componentInstance.editName.set('New rule');
    fixture.componentInstance.updateConditionField(0, 'ip');
    fixture.detectChanges();
    expect(el.querySelector('.cond-error')).toBeNull();
    expect(save().disabled).toBe(true);
  });

  it("shows the server's 422 reason when a save is refused", () => {
    store.createRule.mockReturnValueOnce(throwError(() => new HttpErrorResponse({
      status: 422, error: { detail: [{ msg: `Value error, ${IP_EQUALS_MESSAGE}` }] },
    })));
    fixture.componentInstance.newRule();
    fixture.componentInstance.editName.set('New rule');
    fixture.detectChanges();
    save().click();
    fixture.detectChanges();
    expect(el.querySelector('.save-error')!.textContent!.trim()).toBe(IP_EQUALS_MESSAGE);
    expect(fixture.componentInstance.isNew()).toBe(true);
  });

  it('a failed save for another reason asks to try again', () => {
    store.createRule.mockReturnValueOnce(throwError(() => new HttpErrorResponse({ status: 503 })));
    fixture.componentInstance.newRule();
    fixture.componentInstance.editName.set('New rule');
    fixture.detectChanges();
    save().click();
    fixture.detectChanges();
    expect(el.querySelector('.save-error')!.textContent!.trim()).toBe('Could not save the rule. Try again.');
  });
});
