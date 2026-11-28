import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { App } from '../App';

describe('Agentic Aegis Frontend Foundation', () => {
  it('renders application shell and brand title', () => {
    render(<App />);
    expect(screen.getByText('AGENTIC AEGIS')).toBeInTheDocument();
    expect(screen.getByText('Zero-Trust AI Firewall')).toBeInTheDocument();
  });

  it('renders all 8 primary navigation links', () => {
    render(<App />);
    expect(screen.getAllByText('Security Overview').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Attack Simulator')).toBeInTheDocument();
    expect(screen.getByText('Live Security Monitor')).toBeInTheDocument();
    expect(screen.getByText('Approval Center')).toBeInTheDocument();
    expect(screen.getByText('Agent & Tool Registry')).toBeInTheDocument();
    expect(screen.getByText('Audit & Reports')).toBeInTheDocument();
    expect(screen.getByText('Security Configuration')).toBeInTheDocument();
    expect(screen.getByText('Protected vs Unprotected')).toBeInTheDocument();
  });

  it('renders initial Security Overview page with standard triage bands', () => {
    render(<App />);
    expect(screen.getByText('Security Risk Classification Reference')).toBeInTheDocument();
    expect(screen.getByText('LOW (0–29)')).toBeInTheDocument();
    expect(screen.getByText('MID (30–59)')).toBeInTheDocument();
    expect(screen.getByText('HIGH (60–79)')).toBeInTheDocument();
    expect(screen.getByText('CRITICAL (80–100)')).toBeInTheDocument();
  });
});
