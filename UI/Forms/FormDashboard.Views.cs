using Microsoft.EntityFrameworkCore;
using ModuloCrypto.Core.Contracts;
using ModuloCrypto.Core.Data;
using ModuloCrypto.Core.Models;
using ModuloCrypto.Core.Services;
using ModuloCrypto.Network.Shared;
using ModuloCrypto.Network.V1;
using ModuloCrypto.Network.V2;
using ModuloCrypto.Security;
using ModuloCrypto.Security.Strategies;
using ModuloCrypto.UI.Controls;
using ModuloCrypto.UI.Theme;
using System.Drawing;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows.Forms;

namespace ModuloCrypto.UI.Forms;

public partial class FormDashboard
{
    // Solicitudes (Bandeja)
    private DataGridView _gridSolicitudes = null!;

    // Consultas (Historial)
    private DataGridView _gridConsultas = null!;
    private TextBox _txtSearchHistory = null!;
    private ComboBox _cmbFilterOrigin = null!;

    // Red de Nodos (IP Activa / TOFU / UDP 5099)
    private DataGridView _gridPeers = null!;
    private TextBox _txtEditPeerIp = null!;
    private TextBox _txtEditPeerPort = null!;
    private Label _lblActiveIpEndpoint = null!;
    private Label _lblActiveIpInterface = null!;
    private ComboBox _cmbActiveAdapter = null!;
    private bool _suppressAdapterComboEvent;

    // Ajustes
    private Label _lblSettingsDbStats = null!;
    private TextBox _txtSettingsCertInfo = null!;
    private Label _lblTelegramStatus = null!;
    private Label _lblTelegramPairing = null!;
    private TextBox _txtTelegramToken = null!;
    private NeonButton _btnToggleTelegramBot = null!;
    private CheckBox _chkTelegramSendContent = null!;
    private bool _suppressTelegramToggleEvent;

    /// <summary>
    /// Crea el recuadro de IP Activa exclusivamente para la vista Red de Nodos.
    /// </summary>
    private GlassPanel CreateNetworkViewIpCardControl()
    {
        var ipCard = new GlassPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            MinimumSize = new Size(0, 56),
            CornerRadius = 12,
            NeonBorderGlow = true,
            BorderColor = HologramTheme.HologramCyan,
            FillColorTop = Color.FromArgb(24, 21, 44),
            FillColorBottom = HologramTheme.PanelGlass,
            Padding = new Padding(12, 8, 12, 8),
            Margin = new Padding(0, 0, 0, 8)
        };

        var flow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            BackColor = Color.Transparent,
            Margin = new Padding(0)
        };

        var lblVersionBadge = new Label
        {
            Text = $" {_runtime.VersionBadgeText} ",
            Font = new Font("Cascadia Mono", 8.8f, FontStyle.Bold),
            ForeColor = Color.White,
            BackColor = NodeRuntimeState.IsV2 ? HologramTheme.AccentStart : Color.FromArgb(65, 110, 215),
            AutoSize = true,
            Padding = new Padding(8, 5, 8, 5),
            Margin = new Padding(0, 4, 12, 4),
            TextAlign = ContentAlignment.MiddleCenter
        };

        var lblCaption = new Label
        {
            Text = "MI IP ACTIVA:",
            Font = new Font("Segoe UI", 8.6f, FontStyle.Bold),
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            Margin = new Padding(0, 8, 6, 4),
            BackColor = Color.Transparent
        };

        _lblActiveIpEndpoint = new Label
        {
            Text = $"{NodeRuntimeState.LocalIpAddress}:{NodeRuntimeState.ApiPort}",
            Font = new Font("Cascadia Mono", 12f, FontStyle.Bold),
            ForeColor = HologramTheme.HologramCyan,
            AutoSize = true,
            Margin = new Padding(0, 3, 10, 4),
            BackColor = Color.Transparent
        };

        _lblActiveIpInterface = new Label
        {
            Text = $"[{NodeRuntimeState.ActiveInterfaceName}]",
            Font = new Font("Segoe UI", 8.8f, FontStyle.Bold),
            ForeColor = NodeRuntimeState.IsLoopbackFallback ? HologramTheme.Warning : HologramTheme.Success,
            AutoSize = true,
            Margin = new Padding(0, 7, 12, 4),
            BackColor = Color.Transparent
        };

        _cmbActiveAdapter = new ComboBox
        {
            Size = new Size(215, 28),
            Font = new Font("Cascadia Mono", 8.4f, FontStyle.Bold),
            Margin = new Padding(0, 4, 10, 4)
        };
        HologramTheme.StyleComboBox(_cmbActiveAdapter, HologramTheme.HologramCyan);
        _cmbActiveAdapter.SelectedIndexChanged += async (_, _) =>
        {
            if (_suppressAdapterComboEvent) return;
            if (_cmbActiveAdapter.SelectedItem is LocalNetworkEndpoint ep)
            {
                NetworkAddressService.SelectActiveEndpoint(ep.Ipv4Address);
                RefreshActiveIpCardUi();
                await _runtime.AnnouncePresenceAsync();
            }
        };

        var btnCopyIp = new NeonButton
        {
            Text = "📋 Copiar IP",
            Variant = NeonButtonVariant.Cyan,
            CornerRadius = 8,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnCopyIp.FitToText(minWidth: 118, height: 32);
        btnCopyIp.Click += async (_, _) =>
        {
            string epText = $"{NodeRuntimeState.LocalIpAddress}:{NodeRuntimeState.ApiPort}";
            Clipboard.SetText(epText);
            btnCopyIp.Text = "✓ Copiada";
            btnCopyIp.Variant = NeonButtonVariant.Success;
            btnCopyIp.FitToText(minWidth: 118, height: 32);
            await Task.Delay(1300);
            if (!btnCopyIp.IsDisposed)
            {
                btnCopyIp.Text = "📋 Copiar IP";
                btnCopyIp.Variant = NeonButtonVariant.Cyan;
                btnCopyIp.FitToText(minWidth: 118, height: 32);
            }
        };

        var btnRefreshIp = new NeonButton
        {
            Text = "↻ Refrescar IP",
            Variant = NeonButtonVariant.Secondary,
            CornerRadius = 8,
            Margin = new Padding(0, 2, 4, 2)
        };
        btnRefreshIp.FitToText(minWidth: 128, height: 32);
        btnRefreshIp.Click += async (_, _) =>
        {
            btnRefreshIp.Enabled = false;
            NetworkAddressService.RefreshRuntimePrimaryEndpoint();
            RefreshActiveIpCardUi();
            await _runtime.AnnouncePresenceAsync();
            RefreshNetworkGrid();
            btnRefreshIp.Enabled = true;
        };

        flow.Controls.AddRange(new Control[]
        {
            lblVersionBadge,
            lblCaption,
            _lblActiveIpEndpoint,
            _lblActiveIpInterface,
            _cmbActiveAdapter,
            btnCopyIp,
            btnRefreshIp
        });

        ipCard.Controls.Add(flow);
        return ipCard;
    }

    private void RefreshActiveIpCardUi()
    {
        var endpoints = NetworkAddressService.GetAvailableIpv4Endpoints();
        string endpointDisplay = $"{NodeRuntimeState.LocalIpAddress}:{NodeRuntimeState.ApiPort}";
        string ifaceDisplay = NodeRuntimeState.IsLoopbackFallback
            ? "[Sin red LAN]"
            : $"[{NodeRuntimeState.ActiveInterfaceName} • Bcast {NodeRuntimeState.SubnetBroadcastAddress}]";

        if (_lblActiveIpEndpoint != null)
            _lblActiveIpEndpoint.Text = endpointDisplay;

        if (_lblActiveIpInterface != null)
        {
            _lblActiveIpInterface.Text = ifaceDisplay;
            _lblActiveIpInterface.ForeColor = NodeRuntimeState.IsLoopbackFallback ? HologramTheme.Warning : HologramTheme.Success;
        }

        if (_cmbActiveAdapter != null)
        {
            _suppressAdapterComboEvent = true;
            try
            {
                _cmbActiveAdapter.Items.Clear();
                int selIdx = 0;
                for (int i = 0; i < endpoints.Count; i++)
                {
                    _cmbActiveAdapter.Items.Add(endpoints[i]);
                    if (string.Equals(endpoints[i].Ipv4Address, NodeRuntimeState.LocalIpAddress, StringComparison.OrdinalIgnoreCase))
                        selIdx = i;
                }
                if (_cmbActiveAdapter.Items.Count > 0)
                    _cmbActiveAdapter.SelectedIndex = selIdx;
                _cmbActiveAdapter.Visible = endpoints.Count > 1;
            }
            finally
            {
                _suppressAdapterComboEvent = false;
            }
        }

        var selfPeer = NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
            string.Equals(p.NodeId, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase));
        if (selfPeer != null)
        {
            selfPeer.IpAddress = NodeRuntimeState.LocalIpAddress;
            selfPeer.Port = NodeRuntimeState.ApiPort;
        }
    }

    private void HandleNetworkEndpointsChangedEvent(LocalNetworkEndpoint ep)
    {
        if (IsHandleCreated && !IsDisposed)
        {
            BeginInvoke(async () =>
            {
                RefreshActiveIpCardUi();
                RefreshNetworkGrid();
                RefreshTargetPeerCombo();
                await _runtime.AnnouncePresenceAsync();
            });
        }
    }

    private void BuildSolicitudesView()
    {
        var panel = new Panel { Dock = DockStyle.Fill, BackColor = HologramTheme.BackgroundBase, Visible = false };
        _views["inbox"] = panel;
        _viewHost.Controls.Add(panel);

        var card = new GlassPanel { Dock = DockStyle.Fill, CornerRadius = 18, Padding = new Padding(18) };

        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 2,
            BackColor = HologramTheme.PanelGlass
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var titleStack = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = HologramTheme.PanelGlass
        };
        var lblTitle = new Label
        {
            Text = $"Solicitudes Entrantes (.ZIP v{NodeRuntimeState.ProtocolVersion}) — {NodeRuntimeState.CurrentNodeId}",
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = HologramTheme.TextPrimary,
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = HologramTheme.PanelGlass
        };
        string subInbox = NodeRuntimeState.IsV2
            ? "Validación de 14 pasos: 3 archivos planos, Anti-ZIP-Bomb, RSA-PSS-SHA256 (11 campos), TOFU y Anti-Replay"
            : "Modo Híbrido v1.0: soporte de 5 archivos (manifest.json, datos.enc, payload.bin, certificado.pem, root_cert.cer) y descifrado remoto";

        var lblSub = new Label
        {
            Text = subInbox,
            Font = HologramTheme.FontBody(8.8f),
            ForeColor = HologramTheme.TextSecondary,
            Dock = DockStyle.Top,
            AutoSize = true,
            Padding = new Padding(0, 2, 0, 2),
            BackColor = HologramTheme.PanelGlass
        };
        titleStack.Controls.Add(lblSub);
        titleStack.Controls.Add(lblTitle);

        var btnFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            Padding = new Padding(0, 8, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        var btnAccept = new NeonButton { Text = "✓ Aceptar y Descifrar", Variant = NeonButtonVariant.Success, Margin = new Padding(0, 2, 8, 2) };
        btnAccept.FitToText(minWidth: 165, height: 36);
        btnAccept.Click += async (_, _) =>
        {
            btnAccept.Enabled = false;
            try { await HandleAcceptAndDecryptSolicitudAsync(); }
            finally { if (!btnAccept.IsDisposed) btnAccept.Enabled = true; }
        };

        var btnReject = new NeonButton { Text = "✕ Rechazar", Variant = NeonButtonVariant.Danger, Margin = new Padding(0, 2, 8, 2) };
        btnReject.FitToText(minWidth: 105, height: 36);
        btnReject.Click += async (_, _) => await HandleUpdateSolicitudEstadoAsync("Rechazada");

        var btnForward = new NeonButton
        {
            Text = NodeRuntimeState.IsV2 ? "↪ Reenviar v2.0" : "↪ Reenviar v1.0",
            Variant = NeonButtonVariant.Primary,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnForward.FitToText(minWidth: 136, height: 36);
        btnForward.Click += async (_, _) =>
        {
            btnForward.Enabled = false;
            try { await HandleForwardSelectedSolicitudAsync(); }
            finally { if (!btnForward.IsDisposed) btnForward.Enabled = true; }
        };

        var btnImportZip = new NeonButton { Text = "📥 Importar .ZIP", Variant = NeonButtonVariant.Cyan, Margin = new Padding(0, 2, 8, 2) };
        btnImportZip.FitToText(minWidth: 132, height: 36);
        btnImportZip.Click += (_, _) => HandleImportZipToInbox();

        var btnCleanOrphans = new NeonButton { Text = "Limpiar", Variant = NeonButtonVariant.Secondary, Margin = new Padding(0, 2, 8, 2) };
        btnCleanOrphans.FitToText(minWidth: 96, height: 38);
        btnCleanOrphans.Click += (_, _) => HandleCleanOrphanSolicitudes();

        var btnDeleteSolicitud = new NeonButton { Text = "🗑 Eliminar", Variant = NeonButtonVariant.Danger, Margin = new Padding(0, 2, 8, 2) };
        btnDeleteSolicitud.FitToText(minWidth: 108, height: 38);
        btnDeleteSolicitud.Click += (_, _) => HandleDeleteSelectedSolicitud();

        var btnRefresh = new NeonButton { Text = "↻ Actualizar", Variant = NeonButtonVariant.Secondary, Margin = new Padding(0, 2, 8, 2) };
        btnRefresh.FitToText(minWidth: 110, height: 38);
        btnRefresh.Click += (_, _) =>
        {
            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
            RefreshConsultasGrid();
        };

        // Candado de requestId (como el del EQ06): 🔒 obligatorio / 🔓 opcional
        var btnRequestId = new NeonButton { Margin = new Padding(0, 2, 8, 2), CornerRadius = 7 };
        void PaintRequestIdButton()
        {
            bool on = RequestIdPolicy.Enabled;
            btnRequestId.Text = on ? "🔒 requestId: Obligatorio" : "🔓 requestId: Opcional";
            btnRequestId.Variant = on ? NeonButtonVariant.Success : NeonButtonVariant.Secondary;
            btnRequestId.FitToText(minWidth: 190, height: 38);
            btnRequestId.Invalidate();
        }
        PaintRequestIdButton();
        btnRequestId.Click += (_, _) =>
        {
            bool turnOn = !RequestIdPolicy.Enabled;
            RequestIdPolicy.Enabled = turnOn;
            PaintRequestIdButton();
            NodeRuntimeState.AddNetworkLog("LOCAL", NodeRuntimeState.CurrentNodeId, "requestId", 200,
                turnOn ? "requestId obligatorio (candado cerrado)" : "requestId opcional (candado abierto)");
            HologramDialog.ShowInfo(this,
                turnOn
                    ? "requestId OBLIGATORIO.\n\n• Los paquetes que mandes llevarán requestId.\n• Los paquetes que lleguen sin requestId se rechazan con 400 E-MANIFEST."
                    : "requestId OPCIONAL.\n\n• Se aceptan paquetes con o sin requestId.\n• Tus paquetes nuevos se mandan sin requestId (como antes).",
                "Candado de requestId");
        };

        btnFlow.Controls.AddRange(new Control[]
        {
            btnAccept,
            btnReject,
            btnForward,
            btnImportZip,
            btnCleanOrphans,
            btnDeleteSolicitud,
            btnRefresh,
            btnRequestId
        });

        header.Controls.Add(titleStack, 0, 0);
        header.Controls.Add(btnFlow, 0, 1);

        _gridSolicitudes = new DataGridView { Dock = DockStyle.Fill };
        HologramTheme.StyleDataGrid(_gridSolicitudes);
        _gridSolicitudes.CellFormatting += (_, e) =>
        {
            if (_gridSolicitudes.Columns[e.ColumnIndex].Name == "FirmaX509" && e.Value is string s)
                e.CellStyle!.ForeColor = s.Contains("Válida") ? HologramTheme.Success : HologramTheme.Danger;
            else if (_gridSolicitudes.Columns[e.ColumnIndex].Name == "Estado" && e.Value is string st)
                e.CellStyle!.ForeColor = st == "Aceptada" ? HologramTheme.Success :
                                         st == "Rechazada" ? HologramTheme.Danger : HologramTheme.Warning;
        };

        var gridWrap = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 10, 0, 0), BackColor = HologramTheme.PanelGlass };
        gridWrap.Controls.Add(_gridSolicitudes);

        card.Controls.Add(gridWrap);
        card.Controls.Add(header);
        panel.Controls.Add(card);
    }

    private void RefreshSolicitudesGrid()
    {
        if (_gridSolicitudes == null) return;
        using var db = new AppDbContext();
        var list = db.SolicitudesEntrantes
            .AsNoTracking()
            .OrderByDescending(s => s.FechaRecepcion)
            .ThenByDescending(s => s.Id)
            .ToList();

        var rows = list
            .Select(s => new
            {
                s.Id,
                PacketId = s.PacketId.Length > 12 ? s.PacketId.Substring(0, 12) + "..." : s.PacketId,
                SourceNode = s.NodoOrigen,
                s.IpOrigen,
                s.NombreZip,
                Algoritmo = s.AlgoritmoCodigo,
                FirmaX509 = s.FirmaX509Valida ? "✓ X.509 Válida" : "✕ Inválida / Sin firma",
                s.Estado,
                Recibido = s.FechaRecepcion.ToString("yyyy-MM-dd HH:mm:ss")
            })
            .ToList();

        _gridSolicitudes.DataSource = null;
        _gridSolicitudes.DataSource = rows;
    }

    private void HandleCleanOrphanSolicitudes()
    {
        try
        {
            using var db = new AppDbContext();
            var pendingList = db.SolicitudesEntrantes
                .Where(s => s.Estado == "Pendiente")
                .ToList();

            var orphans = pendingList
                .Where(s => string.IsNullOrWhiteSpace(s.RutaZipTemporal) || !File.Exists(s.RutaZipTemporal))
                .ToList();

            if (orphans.Count == 0)
            {
                HologramDialog.ShowInfo(this,
                    "No se encontraron solicitudes pendientes huérfanas (todos los paquetes .zip pendientes existen en disco).",
                    "Limpiar Solicitudes Huérfanas");
                return;
            }

            var choice = HologramDialog.ShowQuestion(this,
                $"Se detectaron {orphans.Count} solicitud(es) en estado 'Pendiente' cuyo archivo .zip temporal ya no existe en disco.\n\n" +
                $"• Pulsa [Sí] para ELIMINARLAS permanentemente de SolicitudesEntrantes.\n" +
                $"• Pulsa [No] para marcarlas como 'Rechazada'.\n" +
                $"• Pulsa [Cancelar] para no hacer cambios.",
                "Limpiar Solicitudes Huérfanas",
                includeCancel: true);

            if (choice == DialogResult.Cancel) return;

            if (choice == DialogResult.Yes)
            {
                db.SolicitudesEntrantes.RemoveRange(orphans);
            }
            else
            {
                foreach (var o in orphans)
                    o.Estado = "Rechazada";
            }

            db.SaveChanges();
            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();

            HologramDialog.ShowSuccess(this,
                choice == DialogResult.Yes
                    ? $"Se eliminaron {orphans.Count} solicitud(es) huérfana(s)."
                    : $"Se marcaron {orphans.Count} solicitud(es) huérfana(s) como 'Rechazada'.",
                "Limpieza Completada");
        }
        catch (Exception ex)
        {
            HologramDialog.ShowError(this, $"Error de SQLite al limpiar solicitudes huérfanas:\n{ex.Message}", "Error SQLite");
        }
    }

    private void HandleDeleteSelectedSolicitud()
    {
        if (_gridSolicitudes.SelectedRows.Count == 0) return;
        int id = Convert.ToInt32(_gridSolicitudes.SelectedRows[0].Cells["Id"].Value);

        try
        {
            using var db = new AppDbContext();
            var sol = db.SolicitudesEntrantes.Find(id);
            if (sol == null) return;

            if (HologramDialog.ShowQuestion(this,
                $"¿Eliminar la solicitud #{sol.Id} ({sol.NombreZip} de {sol.NodoOrigen})?",
                "Eliminar Solicitud",
                includeCancel: false) != DialogResult.Yes)
            {
                return;
            }

            db.SolicitudesEntrantes.Remove(sol);
            db.SaveChanges();
            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
        }
        catch (Exception ex)
        {
            HologramDialog.ShowError(this, $"Error de SQLite al eliminar la solicitud:\n{ex.Message}", "Error SQLite");
        }
    }

    private void HandleImportZipToInbox()
    {
        using var ofd = new OpenFileDialog { Filter = $"Paquete Protocolo v{NodeRuntimeState.ProtocolVersion} (*.zip)|*.zip" };
        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            string dir = AppDbContext.IncomingPacketsDirectory;
            Directory.CreateDirectory(dir);
            string dest = Path.Combine(dir, $"{Guid.NewGuid().ToString("N")[..6]}_{Path.GetFileName(ofd.FileName)}");

            if (NodeRuntimeState.IsV2)
            {
                var parsed = V2PacketZipService.ReadPacketZip(ofd.FileName, enforceStrictSignature: true, enforceRequestIdPolicy: true);
                File.Copy(ofd.FileName, dest, true);

                using var db = new AppDbContext();
                var nueva = new SolicitudEntrante
                {
                    PacketId = parsed.Manifest.PacketId,
                    NodoOrigen = parsed.Manifest.SourceNode,
                    IpOrigen = "Importación Local v2.0",
                    NombreZip = Path.GetFileName(ofd.FileName),
                    AlgoritmoCodigo = parsed.Manifest.AlgorithmCode,
                    FirmaX509Valida = parsed.SignatureValid && parsed.IntegrityValid,
                    RutaZipTemporal = dest,
                    Estado = "Pendiente",
                    FechaRecepcion = DateTime.Now
                };
                db.SolicitudesEntrantes.Add(nueva);
                db.SaveChanges();
                NodeRuntimeState.AddNetworkLog("LOCAL", parsed.Manifest.SourceNode, "Importar .ZIP", 202, $"accepted ({parsed.Manifest.AlgorithmCode}, packetId={parsed.Manifest.PacketId})");
            }
            else
            {
                var parsed = V1PacketZipService.ReadPacketZip(ofd.FileName);
                File.Copy(ofd.FileName, dest, true);

                using var db = new AppDbContext();
                var nueva = new SolicitudEntrante
                {
                    PacketId = parsed.Manifest.PacketId,
                    NodoOrigen = parsed.Manifest.NodoRaiz,
                    IpOrigen = "Importación Local v1.0",
                    NombreZip = Path.GetFileName(ofd.FileName),
                    AlgoritmoCodigo = parsed.Manifest.AlgoritmoCodigo,
                    FirmaX509Valida = parsed.SignatureValid && parsed.IntegrityValid,
                    RutaZipTemporal = dest,
                    Estado = "Pendiente",
                    FechaRecepcion = DateTime.Now
                };
                db.SolicitudesEntrantes.Add(nueva);
                db.SaveChanges();
                NodeRuntimeState.AddNetworkLog("LOCAL", parsed.Manifest.NodoRaiz, "Importar .ZIP v1.0", 200, $"accepted ({parsed.Manifest.AlgoritmoCodigo})");
            }

            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
        }
        catch (PacketValidationException pve)
        {
            NodeRuntimeState.AddNetworkLog("LOCAL", "IMPORT", "Importar .ZIP", pve.HttpStatusCode, $"{pve.ErrorCode}: {pve.Message}");
            HologramDialog.ShowWarning(this,
                $"Paquete .zip rechazado por validación de seguridad v2.0:\n\n" +
                $"• Código de Error : {pve.ErrorCode} (HTTP {pve.HttpStatusCode})\n" +
                $"• Detalle         : {pve.Message}",
                "Rechazo de Seguridad v2.0");
        }
        catch (Exception ex)
        {
            HologramDialog.ShowError(this, $"Error al leer paquete .zip:\n{ex.Message}", "Error");
        }
    }

    private async Task HandleForwardSelectedSolicitudAsync()
    {
        if (_gridSolicitudes.SelectedRows.Count == 0) return;
        int id = Convert.ToInt32(_gridSolicitudes.SelectedRows[0].Cells["Id"].Value);

        using var db = new AppDbContext();
        var sol = db.SolicitudesEntrantes.Find(id);
        if (sol == null || !File.Exists(sol.RutaZipTemporal))
        {
            HologramDialog.ShowWarning(this, "No se encontró el archivo .zip temporal de esta solicitud.");
            return;
        }

        try
        {
            string targetPeerId = _cmbTargetPeer.SelectedItem?.ToString()?.Split(' ')[0] ?? "";
            var peer = NodeRuntimeState.NetworkPeers.FirstOrDefault(p => p.NodeId == targetPeerId)
                       ?? NodeRuntimeState.NetworkPeers.First();

            if (NodeRuntimeState.IsV2)
            {
                string repackagedZip = V2PacketZipService.RepackageForForwarding(sol.RutaZipTemporal);
                var parsed = V2PacketZipService.ReadPacketZip(repackagedZip, enforceStrictSignature: true);
                var sendRes = await V2NetworkClient.SendZipPacketAsync(peer, repackagedZip, parsed.Manifest.PacketId, parsed.Manifest.PacketType);

                string fwdMsgV2 =
                    $"{sendRes.Message}\n\n" +
                    $"• Nuevo PacketId : {parsed.Manifest.PacketId}\n" +
                    $"• ProducerNode   : {parsed.Manifest.ProducerNode} (conservado)\n" +
                    $"• SourceNode     : {parsed.Manifest.SourceNode} (re-firmado)";
                string fwdTitleV2 = sendRes.Success ? "Reenvío Estándar v2.0 (Sección 9.6) Exitoso" : "Error en Reenvío v2.0";
                if (sendRes.Success)
                    HologramDialog.ShowSuccess(this, fwdMsgV2, fwdTitleV2);
                else
                    HologramDialog.ShowError(this, fwdMsgV2, fwdTitleV2);
            }
            else
            {
                var sendRes = await V1NetworkClient.SendZipPacketAsync(peer, sol.RutaZipTemporal, sol.PacketId);
                string fwdTitleV1 = sendRes.Success ? "Reenvío v1.0 Exitoso" : "Error en Reenvío v1.0";
                if (sendRes.Success)
                    HologramDialog.ShowSuccess(this, sendRes.Message, fwdTitleV1);
                else
                    HologramDialog.ShowError(this, sendRes.Message, fwdTitleV1);
            }
        }
        catch (Exception ex)
        {
            HologramDialog.ShowError(this, $"Error al reenviar paquete:\n{ex.Message}", "Error");
        }
    }

    private async Task HandleUpdateSolicitudEstadoAsync(string nuevoEstado)
    {
        if (_gridSolicitudes.SelectedRows.Count == 0) return;
        int id = Convert.ToInt32(_gridSolicitudes.SelectedRows[0].Cells["Id"].Value);

        if (string.Equals(nuevoEstado, "Rechazada", StringComparison.OrdinalIgnoreCase))
        {
            await PacketWorkflowService.RejectSolicitudAsync(id, triggeredBy: "PC");
        }
        else
        {
            using var db = new AppDbContext();
            var sol = db.SolicitudesEntrantes.Find(id);
            if (sol == null) return;
            sol.Estado = nuevoEstado;
            db.SaveChanges();
        }

        RefreshSolicitudesGrid();
        RefreshPendingSolicitudesBadge();
    }

    private async Task HandleAcceptAndDecryptSolicitudAsync()
    {
        if (_gridSolicitudes.SelectedRows.Count == 0) return;
        int id = Convert.ToInt32(_gridSolicitudes.SelectedRows[0].Cells["Id"].Value);

        var initialRes = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
            id,
            manualSecretInput: null,
            allowRemoteInverse: true,
            triggeredBy: "PC");

        if (initialRes.Status == AcceptWorkflowStatus.Decrypted)
        {
            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
            RefreshConsultasGrid();
            SwitchView("dashboard");
            return;
        }

        if (initialRes.Status == AcceptWorkflowStatus.MissingZip)
        {
            var sol = initialRes.Solicitud;
            var action = HologramDialog.ShowQuestion(this,
                $"{initialRes.Message}\n" +
                $"Ruta esperada: {sol?.RutaZipTemporal ?? "---"}\n\n" +
                $"• Pulsa [Sí] para ELIMINAR esta solicitud huérfana de SolicitudesEntrantes.\n" +
                $"• Pulsa [No] para marcarla como 'Rechazada'.\n" +
                $"• Pulsa [Cancelar] para conservarla sin cambios.",
                "Archivo .ZIP Temporal No Encontrado",
                includeCancel: true,
                iconType: HologramDialogType.Warning);

            if (action == DialogResult.Yes)
            {
                using var dbDel = new AppDbContext();
                var toRemove = dbDel.SolicitudesEntrantes.Find(id);
                if (toRemove != null)
                {
                    dbDel.SolicitudesEntrantes.Remove(toRemove);
                    dbDel.SaveChanges();
                }
            }
            else if (action == DialogResult.No)
            {
                await PacketWorkflowService.RejectSolicitudAsync(id, triggeredBy: "PC");
            }

            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
            return;
        }

        if (initialRes.Status != AcceptWorkflowStatus.NeedsSecretKey)
        {
            HologramDialog.ShowError(this, initialRes.Message, "Error al Procesar Solicitud");
            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
            return;
        }

        string algCode = initialRes.AlgorithmCode;
        bool naturallySecretless =
            algCode is "HASHSHA" or "RSA" or "ECC" or "DIFFIEHELLMAN" or "DIGITALSIG" or "QUANTUMPQC" or "LAGRANGESHAMIR" or "MILLERRABIN" ||
            (initialRes.PeerAlgorithmProfile?.RequiresSecretOnInverse == false &&
             initialRes.PeerAlgorithmProfile.ResolveSecretFieldNames().Count == 0);

        if (naturallySecretless)
        {
            string ownerLabel = initialRes.ResponsiblePeer?.NodeId ?? initialRes.ProducerNode;
            var choice = HologramDialog.ShowQuestion(this,
                $"{initialRes.Message}\n\n" +
                $"• Pulsa [Sí] para intentar ingresar una llave o secreto manual en LOCAL.\n" +
                $"• Pulsa [No] para GUARDAR el paquete cifrado en Consultas como 'Recibido'.\n" +
                $"• Pulsa [Cancelar] para mantener la solicitud en 'Pendiente'.",
                $"Descifrado Remoto — {ownerLabel}",
                includeCancel: true,
                iconType: HologramDialogType.Warning);

            if (choice == DialogResult.Cancel) return;
            if (choice == DialogResult.No)
            {
                await PersistFailedAttemptAsReceivedAsync(id, initialRes, string.Empty);
                return;
            }

            string? manualAsym = PromptExternalPassphraseModal(
                algCode, initialRes.ProducerNode, initialRes.SourceNode, initialRes.SignatureValid);
            if (manualAsym == null) return;

            var asymRes = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
                id,
                manualSecretInput: manualAsym,
                allowRemoteInverse: false,
                triggeredBy: "PC",
                skipAutoKeyLookup: true);

            if (asymRes.Status == AcceptWorkflowStatus.Decrypted)
            {
                SwitchView("dashboard");
                return;
            }

            await HandleWorkflowFailureWithRetryAsync(id, asymRes, manualAsym, null);
            return;
        }

        var modalRes = PromptV2SecretsModal(
            algCode,
            operation: "inverse",
            producerNode: initialRes.ProducerNode,
            sourceNode: initialRes.SourceNode,
            sigValid: initialRes.SignatureValid,
            profile: initialRes.PeerAlgorithmProfile,
            pubParams: initialRes.PublicParameters,
            targetPeer: initialRes.ResponsiblePeer);

        if (modalRes == null)
            return;

        if (modalRes.RequestDirectRemote)
        {
            var directRes = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
                id,
                manualSecretInput: null,
                allowRemoteInverse: true,
                triggeredBy: "PC",
                forceUnconfirmedRemote: true,
                modalOptionsOverride: modalRes.Options,
                skipAutoKeyLookup: false,
                forceDirectRemote: true);

            if (directRes.Status == AcceptWorkflowStatus.Decrypted)
            {
                SwitchView("dashboard");
                return;
            }

            string failNode = initialRes.ResponsiblePeer?.NodeId ?? initialRes.ProducerNode;
            HologramDialog.ShowError(this,
                $"El nodo {failNode} no devolvió el descifrado ni la llave directa para {initialRes.PacketId} ({algCode}):\n{directRes.Message}\n\n" +
                $"La solicitud permanece intacta; vuelve a intentar ingresando la clave o guárdala en Consultas.",
                $"Descifrado Directo — {failNode}");
            return;
        }

        var execRes = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
            id,
            manualSecretInput: modalRes.LocalSecretKeyString,
            allowRemoteInverse: true,
            triggeredBy: "PC",
            forceUnconfirmedRemote: false,
            modalOptionsOverride: modalRes.Options,
            skipAutoKeyLookup: true);

        if (execRes.Status == AcceptWorkflowStatus.Decrypted)
        {
            SwitchView("dashboard");
            return;
        }

        if (execRes.PeerNeedsTofuConfirmation && execRes.ResponsiblePeer != null)
        {
            var confirmTofu = HologramDialog.ShowQuestion(this,
                $"El nodo dueño {execRes.ResponsiblePeer.NodeId} ({execRes.ResponsiblePeer.BaseUrl}) está Online pero su huella X.509 aún está 'Pendiente Confirmar':\n{execRes.ResponsiblePeer.CertThumbprint}\n\n" +
                $"• [Sí] Fijar huella TOFU y delegar descifrado sellado CC-ENV-1 a {execRes.ResponsiblePeer.NodeId}\n" +
                $"• [No] Descifrar en LOCAL sin enviar al nodo remoto",
                $"Confirmar TOFU para Descifrado Remoto — {execRes.ResponsiblePeer.NodeId}",
                includeCancel: false);

            bool useRemote = confirmTofu == DialogResult.Yes;
            if (useRemote)
            {
                V2NetworkClient.ConfirmPeerTofu(execRes.ResponsiblePeer);
                RefreshNetworkGrid();
            }

            execRes = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
                id,
                manualSecretInput: modalRes.LocalSecretKeyString,
                allowRemoteInverse: useRemote,
                triggeredBy: "PC",
                forceUnconfirmedRemote: useRemote,
                modalOptionsOverride: modalRes.Options,
                skipAutoKeyLookup: true);

            if (execRes.Status == AcceptWorkflowStatus.Decrypted)
            {
                SwitchView("dashboard");
                return;
            }
        }

        await HandleWorkflowFailureWithRetryAsync(id, execRes, modalRes.LocalSecretKeyString, modalRes.Options);
    }

    private async Task HandleWorkflowFailureWithRetryAsync(
        int solicitudId,
        AcceptWorkflowResult currentRes,
        string currentKeyAttempt,
        Dictionary<string, string>? modalOptions)
    {
        var activeRes = currentRes;
        string activeKey = currentKeyAttempt;
        var activeOptions = modalOptions;

        while (activeRes.Status != AcceptWorkflowStatus.Decrypted)
        {
            var retryChoice = HologramDialog.ShowQuestion(this,
                $"No fue posible descifrar el paquete {activeRes.PacketId} ({activeRes.AlgorithmCode}):\n\n" +
                $"Detalle:\n{activeRes.Message}\n\n" +
                $"• Pulsa [Sí] para REINTENTAR ingresando otra clave/llave.\n" +
                $"• Pulsa [No] para GUARDAR el paquete cifrado en Consultas (como 'Recibido') y marcar la solicitud como 'Aceptada'.\n" +
                $"• Pulsa [Cancelar] para dejar la solicitud en estado 'Pendiente'.",
                "Fallo de Descifrado — Reintentar o Guardar en Consultas",
                includeCancel: true,
                iconType: HologramDialogType.Warning);

            if (retryChoice == DialogResult.Cancel)
            {
                RefreshSolicitudesGrid();
                RefreshPendingSolicitudesBadge();
                return;
            }

            if (retryChoice == DialogResult.No)
            {
                await PersistFailedAttemptAsReceivedAsync(solicitudId, activeRes, activeKey);
                return;
            }

            var retryModal = PromptV2SecretsModal(
                activeRes.AlgorithmCode,
                operation: "inverse",
                producerNode: activeRes.ProducerNode,
                sourceNode: activeRes.SourceNode,
                sigValid: activeRes.SignatureValid,
                profile: activeRes.PeerAlgorithmProfile,
                pubParams: activeRes.PublicParameters,
                targetPeer: activeRes.ResponsiblePeer,
                prefillSecret: activeKey);

            if (retryModal == null)
            {
                RefreshSolicitudesGrid();
                RefreshPendingSolicitudesBadge();
                return;
            }

            activeKey = retryModal.LocalSecretKeyString;
            activeOptions = retryModal.Options;

            activeRes = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
                solicitudId,
                manualSecretInput: retryModal.RequestDirectRemote ? null : activeKey,
                allowRemoteInverse: true,
                triggeredBy: "PC",
                forceUnconfirmedRemote: true,
                modalOptionsOverride: activeOptions,
                skipAutoKeyLookup: !retryModal.RequestDirectRemote,
                forceDirectRemote: retryModal.RequestDirectRemote);
        }

        SwitchView("dashboard");
    }

    private async Task PersistFailedAttemptAsReceivedAsync(int solicitudId, AcceptWorkflowResult failedRes, string keyAttempt)
    {
        try
        {
            var storedRec = await PacketWorkflowService.StoreSolicitudAsReceivedAsync(solicitudId, failedRes, keyAttempt);
            if (storedRec == null) return;

            _relayProducerNode = storedRec.NodoRaiz;
            _relayHopHistory = V2PacketZipService.TryDeserializeHops(storedRec.RutaSaltosJson);
            _relayRemoteDecryptLink = storedRec.LinkDescifradoRemoto;
            _isFromNetworkUntrusted = true;

            _activeRecord = storedRec;
            _currentFileName = storedRec.NombreArchivo;
            _currentExtension = storedRec.Extension;
            _currentBytes = failedRes.CipherPayloadBytes ?? Array.Empty<byte>();
            _isShowingEncrypted = true;

            SelectAlgorithmInCombo(storedRec.AlgoritmoCodigo);
            UpdateMetadataPanel(storedRec, failedRes.SignatureValid, failedRes.HasSignature);
            HideVerificationBanner();
            _hologram.TriggerEncryptAnimation(storedRec.AlgoritmoCodigo);
            RenderCurrentBytesInViewer();

            RefreshSolicitudesGrid();
            RefreshPendingSolicitudesBadge();
            RefreshConsultasGrid();
            SwitchView("dashboard");
        }
        catch (Exception sqlEx)
        {
            HologramDialog.ShowError(this,
                $"Error exacto de SQLite al guardar el registro recibido en Consultas:\n{sqlEx.Message}",
                "Error SQLite");
        }
    }

    private sealed record V2SecretsModalResult(
        Dictionary<string, string>? SecretsDictionary,
        Dictionary<string, string>? Options,
        string LocalSecretKeyString,
        bool RequestDirectRemote = false);

    /// <summary>
    /// Da a la ventana de parámetros el alto de todos sus campos; si no cabe en la pantalla, usa barra de desplazamiento.
    /// </summary>
    private static void FitModalToContent(Form dlg, Control card, Control layout, Control owner)
    {
        int innerWidth = Math.Max(layout.MinimumSize.Width, Math.Min(layout.MaximumSize.Width > 0 ? layout.MaximumSize.Width : 580, card.ClientSize.Width - card.Padding.Horizontal));
        Size pref = layout.GetPreferredSize(new Size(innerWidth, 0));
        int width = Math.Max(dlg.MinimumSize.Width, Math.Max(pref.Width, innerWidth) + card.Padding.Horizontal + 4);
        int height = pref.Height + card.Padding.Vertical + 4;

        Rectangle area = Screen.FromControl(owner).WorkingArea;
        int maxHeight = Math.Max(dlg.MinimumSize.Height, area.Height - 40);
        if (height > maxHeight)
        {
            height = maxHeight;
            if (card is ScrollableControl sc) sc.AutoScroll = true;
            width += SystemInformation.VerticalScrollBarWidth;
        }

        dlg.AutoSize = false;
        dlg.ClientSize = new Size(width, Math.Max(dlg.MinimumSize.Height, height));

        Rectangle ownerBounds = owner.RectangleToScreen(owner.ClientRectangle);
        int x = ownerBounds.Left + (ownerBounds.Width - dlg.Width) / 2;
        int y = ownerBounds.Top + (ownerBounds.Height - dlg.Height) / 2;
        x = Math.Max(area.Left, Math.Min(x, area.Right - dlg.Width));
        y = Math.Max(area.Top, Math.Min(y, area.Bottom - dlg.Height));
        dlg.Location = new Point(x, y);
    }

    private V2SecretsModalResult? PromptV2SecretsModal(
        string algCode,
        string operation,
        string producerNode,
        string sourceNode,
        bool sigValid,
        V2AlgorithmProfileDto? profile = null,
        Dictionary<string, string>? pubParams = null,
        PeerNode? targetPeer = null,
        string? prefillSecret = null)
    {
        string normAlg = algCode.Trim().ToUpperInvariant();
        bool isForward = string.Equals(operation, "forward", StringComparison.OrdinalIgnoreCase);

        // Algoritmos sin secreto de usuario o custodiados en servidor dueño: no abrir modal
        if (normAlg == "HASHSHA")
        {
            string hashAlg = pubParams != null && pubParams.TryGetValue("hashAlgorithm", out var pubH) && !string.IsNullOrWhiteSpace(pubH)
                ? pubH.Trim()
                : "SHA-256";
            return new V2SecretsModalResult(
                null,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["hashAlgorithm"] = hashAlg },
                string.Empty);
        }

        if (normAlg is "RSA" or "ECC" or "DIFFIEHELLMAN" or "DIGITALSIG" or "QUANTUMPQC" or "LAGRANGESHAMIR" or "MILLERRABIN")
        {
            return new V2SecretsModalResult(null, null, string.Empty);
        }

        var profileFields = profile?.ResolveSecretFieldNames() ?? new List<string>();
        if (profile != null)
        {
            bool needsSecret = isForward ? (profile.RequiresSecret ?? true) : (profile.RequiresSecretOnInverse ?? true);
            if (!needsSecret && profileFields.Count == 0 && normAlg is "LSBSTEGO" or "DFTSPECTRAL")
                return new V2SecretsModalResult(null, null, string.Empty);
        }

        bool isOptionalSecret = normAlg is "LSBSTEGO" or "DFTSPECTRAL";
        int? affinePrefillModulus = null;

        // Construir definición dinámica de campos (Tabla 4.2 + perfil remoto /api/algorithms)
        var fieldDefs = new List<(string Name, string Label, string DefaultValue, bool AllowGenerate, int GenBytes)>();
        if (profileFields.Count > 0 && normAlg != "EUCLIDESAFFINE")
        {
            foreach (string fn in profileFields)
            {
                string fTrim = fn.Trim();
                string defVal = normAlg switch
                {
                    "CAESAR" => "3",
                    "VIGENERE" => "CRIPTOGRAFIA",
                    "XORASM" => "clave123",
                    "HMACSHA256" => isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : "",
                    "AESGCM" or "CHACHA20" => isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : "clave-aes-256-segura",
                    "DES" => isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(8)) : "claveDES",
                    "TRIPLEDES" => isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)) : "clave-3des-96-ede",
                    "FISHERYATES" => isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : "clave-fisher-yates",
                    "LORENZSZ40" => "clave-lorenz-sz40",
                    _ when isOptionalSecret => "",
                    _ => "clave-prueba"
                };
                if (!string.IsNullOrWhiteSpace(prefillSecret))
                    defVal = prefillSecret.Trim();

                bool allowGen = normAlg is "HMACSHA256" or "AESGCM" or "CHACHA20" or "DES" or "TRIPLEDES" or "FISHERYATES";
                int genBytes = normAlg == "DES" ? 8 : normAlg == "TRIPLEDES" ? 24 : 32;
                string lblText = isOptionalSecret
                    ? $"{fTrim} (opcional — dejar vacío si no usa secreto):"
                    : $"Campo secreto '{fTrim}' ({normAlg}):";
                fieldDefs.Add((fTrim, lblText, defVal, allowGen, genBytes));
            }
        }
        else if (normAlg == "EUCLIDESAFFINE")
        {
            // Igual que el EQ06: a y b son secretos obligatorios, sin valores inventados.
            string defA = string.Empty, defB = string.Empty;
            if (!string.IsNullOrWhiteSpace(prefillSecret) &&
                EuclidesAffineStrategy.TryParseAffineParameters(prefillSecret, null, isEncrypt: true, out int pA, out int pB, out int pM))
            {
                defA = pA.ToString(System.Globalization.CultureInfo.InvariantCulture);
                defB = pB.ToString(System.Globalization.CultureInfo.InvariantCulture);
                affinePrefillModulus = pM;
            }
            fieldDefs.Add(("a", "Multiplicador 'a' (coprimo con el módulo — impar para mod 256; 1,3,5,7,9,11,15,17,19,21,23,25 para mod 26):", defA, false, 0));
            fieldDefs.Add(("b", "Desplazamiento 'b' (entero):", defB, false, 0));
        }
        else if (normAlg == "CAESAR")
        {
            fieldDefs.Add(("shift", "Desplazamiento 'shift' (entero, ej. 3):", string.IsNullOrWhiteSpace(prefillSecret) ? "3" : prefillSecret.Trim(), false, 0));
        }
        else if (normAlg == "VIGENERE")
        {
            fieldDefs.Add(("key", "Clave Vigenère ('key', ej. CRIPTOGRAFIA):", string.IsNullOrWhiteSpace(prefillSecret) ? "CRIPTOGRAFIA" : prefillSecret.Trim(), false, 0));
        }
        else if (normAlg == "XORASM")
        {
            fieldDefs.Add(("key", "Llave XOR 1–8 bytes ('key', ej. clave123):", string.IsNullOrWhiteSpace(prefillSecret) ? "clave123" : prefillSecret.Trim(), false, 0));
        }
        else if (normAlg == "HMACSHA256")
        {
            string defHmac = !string.IsNullOrWhiteSpace(prefillSecret)
                ? prefillSecret.Trim()
                : (isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : string.Empty);
            fieldDefs.Add(("key", "Llave HMAC ('key' >= 32 B en Base64 o frase UTF-8):", defHmac, true, 32));
        }
        else if (normAlg is "AESGCM" or "CHACHA20" or "DES" or "TRIPLEDES")
        {
            int genLen = normAlg == "DES" ? 8 : normAlg == "TRIPLEDES" ? 24 : 32;
            string defSym = !string.IsNullOrWhiteSpace(prefillSecret)
                ? prefillSecret.Trim()
                : (isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(genLen)) : (normAlg == "DES" ? "claveDES" : normAlg == "TRIPLEDES" ? "clave-3des-96-ede" : "clave-aes-256-segura"));
            fieldDefs.Add(("key", $"Llave simétrica ('key', Base64 {genLen} B o frase):", defSym, isForward, genLen));
        }
        else if (normAlg == "FISHERYATES")
        {
            string defFy = !string.IsNullOrWhiteSpace(prefillSecret)
                ? prefillSecret.Trim()
                : (isForward ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : "clave-fisher-yates");
            fieldDefs.Add(("seed", "Semilla Fisher-Yates ('seed'):", defFy, isForward, 32));
        }
        else if (normAlg == "LORENZSZ40")
        {
            fieldDefs.Add(("wheelStarts", "Estado inicial / semilla Lorenz ('wheelStarts'):", string.IsNullOrWhiteSpace(prefillSecret) ? "clave-lorenz-sz40" : prefillSecret.Trim(), false, 0));
        }
        else if (normAlg is "LSBSTEGO" or "DFTSPECTRAL")
        {
            string fn = normAlg == "LSBSTEGO" ? "password" : "key";
            fieldDefs.Add((fn, $"Secreto opcional '{fn}' (dejar vacío si no aplica):", prefillSecret?.Trim() ?? string.Empty, false, 0));
        }
        else
        {
            fieldDefs.Add(("key", "Llave o frase secreta ('key'):", string.IsNullOrWhiteSpace(prefillSecret) ? "clave-prueba" : prefillSecret.Trim(), false, 0));
        }

        using var dlg = new Form
        {
            Text = $"Parámetros v2.0 — {algCode}",
            FormBorderStyle = FormBorderStyle.None,
            StartPosition = FormStartPosition.CenterParent,
            AutoScaleMode = AutoScaleMode.Dpi,
            BackColor = HologramTheme.BackgroundBase,
            ForeColor = HologramTheme.TextPrimary,
            KeyPreview = true,
            MinimumSize = new Size(560, 260),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink
        };

        var card = new GlassPanel
        {
            Dock = DockStyle.Fill,
            CornerRadius = 16,
            NeonBorderGlow = true,
            BorderColor = HologramTheme.AccentStart,
            Padding = new Padding(22),
            MinimumSize = new Size(560, 250)
        };

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            BackColor = HologramTheme.PanelGlass,
            MinimumSize = new Size(512, 0),
            MaximumSize = new Size(580, 0)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        string opLabel = isForward ? "Cifrado Remoto (forward)" : "Descifrado / Verificación (inverse)";
        string sigNote = sigValid ? "✓ Firma verificada" : "⚠ Firma no verificada";
        string peerNote = targetPeer != null ? $" • Destino: {targetPeer.NodeId} ({targetPeer.BaseUrl})" : "";

        var lblTitle = new Label
        {
            Text = $"{opLabel} — {normAlg}",
            Font = new Font("Segoe UI", 13.5f, FontStyle.Bold),
            ForeColor = HologramTheme.HologramCyan,
            AutoSize = true,
            MaximumSize = new Size(520, 0),
            Margin = new Padding(0, 0, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        var lblSub = new Label
        {
            Text = $"Productor: {producerNode} • Emisor: {sourceNode} • {sigNote}{peerNote}",
            Font = new Font("Segoe UI", 8.8f),
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            MaximumSize = new Size(520, 0),
            Margin = new Padding(0, 0, 0, 10),
            BackColor = HologramTheme.PanelGlass
        };

        layout.Controls.Add(lblTitle);
        layout.Controls.Add(lblSub);

        var inputBoxes = new Dictionary<string, TextBox>(StringComparer.Ordinal);
        foreach (var fd in fieldDefs)
        {
            var lblField = new Label
            {
                Text = fd.Label,
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                ForeColor = HologramTheme.TextPrimary,
                AutoSize = true,
                Margin = new Padding(0, 4, 0, 3),
                BackColor = HologramTheme.PanelGlass
            };
            layout.Controls.Add(lblField);

            var rowPanel = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                ColumnCount = fd.AllowGenerate ? 3 : 2,
                BackColor = HologramTheme.PanelGlass,
                Margin = new Padding(0, 0, 0, 6)
            };
            rowPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            rowPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            if (fd.AllowGenerate)
                rowPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            var txt = HologramTheme.CreateDarkTextBox(mono: true);
            txt.Dock = DockStyle.Fill;
            txt.MinimumSize = new Size(320, 32);
            txt.Font = new Font("Cascadia Mono", 10f);
            txt.Text = fd.DefaultValue;
            txt.UseSystemPasswordChar = true; // secreto oculto; se muestra con "Ver" (como el EQ06)
            rowPanel.Controls.Add(txt, 0, 0);
            rowPanel.Controls.Add(CreatePeekButton(txt), 1, 0);
            inputBoxes[fd.Name] = txt;

            if (fd.AllowGenerate)
            {
                int byteCount = fd.GenBytes;
                var btnGen = new NeonButton
                {
                    Text = $"🎲 {byteCount} B",
                    Variant = NeonButtonVariant.Cyan,
                    Height = 32,
                    Margin = new Padding(6, 0, 0, 0)
                };
                btnGen.Click += (_, _) => txt.Text = Convert.ToBase64String(RandomNumberGenerator.GetBytes(byteCount));
                rowPanel.Controls.Add(btnGen, 2, 0);
            }

            layout.Controls.Add(rowPanel);
        }

        // Opciones opcionales (p. ej. alphabet para CAESAR/VIGENERE, modulus para EUCLIDESAFFINE, macAlgorithm para HMACSHA256)
        ComboBox? cmbOptionSelector = null;
        string? optionKeyName = null;
        if (normAlg is "CAESAR" or "VIGENERE")
        {
            optionKeyName = "alphabet";
            cmbOptionSelector = new ComboBox();
            HologramTheme.StyleComboBox(cmbOptionSelector);
            cmbOptionSelector.Items.AddRange(new object[] { "BYTE", "A-Z" });
            string existing = pubParams != null && pubParams.TryGetValue("alphabet", out var a) ? a.Trim().ToUpperInvariant() : "BYTE";
            cmbOptionSelector.SelectedItem = existing.Contains("A-Z") ? "A-Z" : "BYTE";
        }
        else if (normAlg == "EUCLIDESAFFINE")
        {
            optionKeyName = "modulus";
            cmbOptionSelector = new ComboBox();
            HologramTheme.StyleComboBox(cmbOptionSelector);
            cmbOptionSelector.Items.AddRange(new object[] { "256 (Bytes / Archivos)", "26 (Texto A-Z)" });
            string existing = pubParams != null && pubParams.TryGetValue("modulus", out var m)
                ? m.Trim()
                : (affinePrefillModulus?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "256");
            cmbOptionSelector.SelectedIndex = existing == "26" ? 1 : 0;
            // Al descifrar, el módulo viene en publicParameters del paquete: se muestra pero no se cambia.
            if (!isForward && pubParams != null && pubParams.ContainsKey("modulus"))
                cmbOptionSelector.Enabled = false;
        }
        else if (normAlg == "HMACSHA256")
        {
            optionKeyName = "macAlgorithm";
            cmbOptionSelector = new ComboBox();
            HologramTheme.StyleComboBox(cmbOptionSelector);
            cmbOptionSelector.Items.AddRange(new object[] { "HMAC-SHA256", "HMAC-SHA512" });
            string existing = pubParams != null && pubParams.TryGetValue("macAlgorithm", out var m) ? m.Trim().ToUpperInvariant() : "HMAC-SHA256";
            cmbOptionSelector.SelectedItem = existing.Contains("512") ? "HMAC-SHA512" : "HMAC-SHA256";
        }

        if (cmbOptionSelector != null && optionKeyName != null)
        {
            var optRow = new FlowLayoutPanel
            {
                AutoSize = true,
                FlowDirection = FlowDirection.LeftToRight,
                BackColor = HologramTheme.PanelGlass,
                Margin = new Padding(0, 2, 0, 6)
            };
            var lblOpt = new Label
            {
                Text = $"Opción '{optionKeyName}':",
                Font = new Font("Segoe UI", 8.8f),
                ForeColor = HologramTheme.TextSecondary,
                AutoSize = true,
                Padding = new Padding(0, 6, 8, 0),
                BackColor = HologramTheme.PanelGlass
            };
            cmbOptionSelector.Width = 170;
            optRow.Controls.Add(lblOpt);
            optRow.Controls.Add(cmbOptionSelector);
            layout.Controls.Add(optRow);
        }

        var lblHint = new Label
        {
            Text = "Los secretos se sellan con CC-ENV-1 (nunca viajan en claro en manifest.json).",
            Font = new Font("Segoe UI", 8.2f),
            ForeColor = HologramTheme.HologramViolet,
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 10),
            BackColor = HologramTheme.PanelGlass
        };
        layout.Controls.Add(lblHint);

        var btnRow = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 2,
            BackColor = HologramTheme.PanelGlass,
            Margin = new Padding(0, 2, 0, 0)
        };
        btnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        btnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));

        V2SecretsModalResult? modalResult = null;

        void ConfirmAndClose()
        {
            var secDict = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var kv in inputBoxes)
            {
                string v = kv.Value.Text.Trim();
                if (!string.IsNullOrEmpty(v))
                    secDict[kv.Key] = v;
            }

            if (secDict.Count == 0 && !isOptionalSecret)
            {
                HologramDialog.ShowWarning(dlg, "Ingresa el parámetro secreto requerido.");
                return;
            }

            Dictionary<string, string>? optsDict = null;
            if (cmbOptionSelector != null && optionKeyName != null && cmbOptionSelector.SelectedItem is string optVal)
            {
                string cleanOptVal = optionKeyName == "modulus"
                    ? (optVal.StartsWith("26", StringComparison.Ordinal) ? "26" : "256")
                    : optVal;
                optsDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [optionKeyName] = cleanOptVal };
            }

            if (normAlg == "EUCLIDESAFFINE")
            {
                // Si escribieron "a,b" (o "a,b,m") en un solo campo, se reparte en a y b.
                if (!secDict.ContainsKey("b"))
                {
                    string joined = secDict.TryGetValue("a", out var onlyA) ? onlyA : string.Empty;
                    if (EuclidesAffineStrategy.TryParseAffineParameters(joined, null, isEncrypt: true, out int jA, out int jB, out int jM))
                    {
                        secDict["a"] = jA.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        secDict["b"] = jB.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        if (cmbOptionSelector != null && cmbOptionSelector.Enabled && joined.Split(',', ';', ':', ' ', '|', '/').Length >= 3)
                        {
                            cmbOptionSelector.SelectedIndex = jM == 26 ? 1 : 0;
                            optsDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["modulus"] = jM == 26 ? "26" : "256" };
                        }
                    }
                }

                if (!secDict.TryGetValue("a", out var avStr) || !secDict.TryGetValue("b", out var bvStr))
                {
                    HologramDialog.ShowWarning(dlg, "EUCLIDESAFFINE requiere los dos secretos: multiplicador 'a' y desplazamiento 'b'.", "Parámetros Afín");
                    return;
                }
                string rawA = avStr;
                string rawB = bvStr;
                string modStr = optsDict != null && optsDict.TryGetValue("modulus", out var mvStr) ? mvStr : "256";
                int modInt = modStr == "26" ? 26 : 256;

                if (!int.TryParse(rawA, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int valA) ||
                    !int.TryParse(rawB, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int valB))
                {
                    HologramDialog.ShowWarning(dlg, "El multiplicador 'a' y el desplazamiento 'b' deben ser números enteros válidos.", "Parámetros Afín");
                    return;
                }

                if (!EuclidesAffineStrategy.IsCoprime(valA, modInt))
                {
                    int gcd = EuclidesAffineStrategy.GreatestCommonDivisor(valA, modInt);
                    HologramDialog.ShowWarning(
                        dlg,
                        $"El multiplicador a={valA} NO es coprimo con el módulo {modInt} (gcd({valA}, {modInt}) = {gcd} != 1).\n\n" +
                        $"• Para módulo 256: 'a' debe ser un entero IMPAR (ej. 3, 5, 7, 9, 11...).\n" +
                        $"• Para módulo 26: 'a' debe ser 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23 o 25.",
                        "Multiplicador 'a' No Coprimo");
                    return;
                }

                secDict["a"] = valA.ToString(System.Globalization.CultureInfo.InvariantCulture);
                secDict["b"] = valB.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            else if (normAlg == "CAESAR")
            {
                string rawShift = secDict.Values.FirstOrDefault() ?? "3";
                if (!int.TryParse(rawShift, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int shiftVal))
                {
                    HologramDialog.ShowWarning(dlg, "El desplazamiento ('shift') de César debe ser un número entero (ej. 3).", "Parámetro César");
                    return;
                }
                secDict["shift"] = shiftVal.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            if (normAlg == "XORASM" && isForward)
            {
                optsDict ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (!optsDict.ContainsKey("rotation")) optsDict["rotation"] = "ROL";
                if (!optsDict.ContainsKey("rotationBits")) optsDict["rotationBits"] = "3";
            }

            string localStr;
            if (normAlg == "EUCLIDESAFFINE")
            {
                string modStr = optsDict != null && optsDict.TryGetValue("modulus", out var mvStr) ? mvStr : "256";
                localStr = $"{secDict["a"]},{secDict["b"]},{modStr}";
            }
            else if (normAlg == "CAESAR" && isForward && optsDict != null && optsDict.TryGetValue("alphabet", out var cAlph))
            {
                localStr = $"{(secDict.TryGetValue("shift", out var sv) ? sv : secDict.Values.FirstOrDefault() ?? "3")},{cAlph}";
            }
            else if (normAlg == "VIGENERE" && isForward && optsDict != null && optsDict.TryGetValue("alphabet", out var vAlph) && vAlph == "A-Z")
            {
                localStr = JsonSerializer.Serialize(new { key = secDict.Values.FirstOrDefault() ?? "CRIPTOGRAFIA", alphabet = "A-Z" });
            }
            else
            {
                localStr = secDict.Count > 0 ? secDict.Values.First() : string.Empty;
            }

            modalResult = new V2SecretsModalResult(
                secDict.Count > 0 ? secDict : null,
                optsDict,
                localStr,
                RequestDirectRemote: false);
            dlg.DialogResult = DialogResult.OK;
            dlg.Close();
        }

        if (!isForward)
        {
            string targetLabel = targetPeer != null ? targetPeer.NodeId : producerNode;
            var btnAskNodeDirect = new NeonButton
            {
                Text = $"🌐 Pedir descifrado directo al nodo ({targetLabel})",
                Variant = NeonButtonVariant.Cyan,
                Dock = DockStyle.Top,
                Height = 38,
                Margin = new Padding(0, 0, 0, 8)
            };
            btnAskNodeDirect.Click += (_, _) =>
            {
                Dictionary<string, string>? optsDirect = null;
                if (cmbOptionSelector != null && optionKeyName != null && cmbOptionSelector.SelectedItem is string optVal)
                    optsDirect = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [optionKeyName] = optVal };

                modalResult = new V2SecretsModalResult(null, optsDirect, string.Empty, RequestDirectRemote: true);
                dlg.DialogResult = DialogResult.OK;
                dlg.Close();
            };
            layout.Controls.Add(btnAskNodeDirect);
        }

        var btnOk = new NeonButton
        {
            Text = isForward ? "🔒 Enviar y Cifrar" : "🔓 Aceptar y Descifrar",
            Variant = NeonButtonVariant.Success,
            Dock = DockStyle.Fill,
            Height = 42,
            Margin = new Padding(0, 0, 6, 0)
        };
        btnOk.Click += (_, _) => ConfirmAndClose();

        var btnCancel = new NeonButton
        {
            Text = "Cancelar",
            Variant = NeonButtonVariant.Secondary,
            Dock = DockStyle.Fill,
            Height = 42,
            Margin = new Padding(6, 0, 0, 0)
        };
        btnCancel.Click += (_, _) =>
        {
            dlg.DialogResult = DialogResult.Cancel;
            dlg.Close();
        };

        btnRow.Controls.Add(btnOk, 0, 0);
        btnRow.Controls.Add(btnCancel, 1, 0);
        layout.Controls.Add(btnRow);

        card.Controls.Add(layout);
        dlg.Controls.Add(card);

        dlg.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                ConfirmAndClose();
            }
            else if (e.KeyCode == Keys.Escape)
            {
                dlg.DialogResult = DialogResult.Cancel;
                dlg.Close();
            }
        };

        // La ventana se ajusta a su contenido (antes se quedaba en 560x260 y cortaba 'b' y el módulo).
        dlg.Load += (_, _) => FitModalToContent(dlg, card, layout, this);
        return dlg.ShowDialog(this) == DialogResult.OK ? modalResult : null;
    }

    private string? PromptExternalPassphraseModal(string algCode, string producerNode, string sourceNode, bool sigValid)
    {
        var modal = PromptV2SecretsModal(algCode, "inverse", producerNode, sourceNode, sigValid);
        return modal?.LocalSecretKeyString;
    }

    private void BuildConsultasView()
    {
        var panel = new Panel { Dock = DockStyle.Fill, BackColor = HologramTheme.BackgroundBase, Visible = false };
        _views["history"] = panel;
        _viewHost.Controls.Add(panel);

        var card = new GlassPanel { Dock = DockStyle.Fill, CornerRadius = 18, Padding = new Padding(18) };

        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 2,
            BackColor = HologramTheme.PanelGlass
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var lblTitle = new Label
        {
            Text = $"Consultas de Registros ({NodeRuntimeState.CurrentNodeId} • v{NodeRuntimeState.ProtocolVersion})",
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = HologramTheme.TextPrimary,
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = HologramTheme.PanelGlass
        };

        var controlsFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            Padding = new Padding(0, 8, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        _txtSearchHistory = HologramTheme.CreateDarkTextBox();
        _txtSearchHistory.PlaceholderText = "Buscar por archivo, algoritmo, nodo origen o PacketId...";
        _txtSearchHistory.Size = new Size(280, 30);
        _txtSearchHistory.Margin = new Padding(0, 5, 10, 4);
        _txtSearchHistory.TextChanged += (_, _) => RefreshConsultasGrid();

        _cmbFilterOrigin = new ComboBox
        {
            Size = new Size(140, 30),
            Margin = new Padding(0, 5, 14, 4),
            Font = new Font("Segoe UI", 9f, FontStyle.Bold)
        };
        HologramTheme.StyleComboBox(_cmbFilterOrigin);
        _cmbFilterOrigin.Items.AddRange(new object[] { "Todos", "Local", "Relay", "Recibido", "Resultado", "API-v2.0" });
        _cmbFilterOrigin.SelectedIndex = 0;
        _cmbFilterOrigin.SelectedIndexChanged += (_, _) => RefreshConsultasGrid();

        var btnLoad = new NeonButton { Text = "⚡ Cargar en Dashboard", Variant = NeonButtonVariant.Primary, Margin = new Padding(0, 2, 8, 2) };
        btnLoad.FitToText(minWidth: 175, height: 36);
        btnLoad.Click += (_, _) => LoadSelectedHistoryRecord();

        var btnCopyKeyRef = new NeonButton { Text = "🔗 Copiar Link", Variant = NeonButtonVariant.Secondary, Margin = new Padding(0, 2, 8, 2) };
        btnCopyKeyRef.FitToText(minWidth: 124, height: 36);
        btnCopyKeyRef.Click += (_, _) =>
        {
            var r = GetSelectedRegistro();
            if (r == null) return;
            string kr = string.IsNullOrWhiteSpace(r.LinkDescifradoRemoto) ? $"keyRef://{r.NodoRaiz}/{r.PacketId}" : r.LinkDescifradoRemoto;
            Clipboard.SetText(kr);
            HologramDialog.ShowSuccess(this, $"Referencia copiada:\n{kr}", "Portapapeles");
        };

        var btnDelete = new NeonButton { Text = "🗑 Eliminar", Variant = NeonButtonVariant.Danger, Margin = new Padding(0, 2, 8, 2) };
        btnDelete.FitToText(minWidth: 110, height: 36);
        btnDelete.Click += (_, _) =>
        {
            var r = GetSelectedRegistro();
            if (r == null) return;
            using var db = new AppDbContext();
            var entity = db.RegistrosCifrados.Find(r.Id);
            if (entity != null) { db.RegistrosCifrados.Remove(entity); db.SaveChanges(); }
            RefreshConsultasGrid();
        };

        controlsFlow.Controls.AddRange(new Control[] { _txtSearchHistory, _cmbFilterOrigin, btnLoad, btnCopyKeyRef, btnDelete });

        header.Controls.Add(lblTitle, 0, 0);
        header.Controls.Add(controlsFlow, 0, 1);

        _gridConsultas = new DataGridView { Dock = DockStyle.Fill };
        HologramTheme.StyleDataGrid(_gridConsultas);
        _gridConsultas.CellDoubleClick += (_, _) => LoadSelectedHistoryRecord();

        var gridWrap = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 10, 0, 0), BackColor = HologramTheme.PanelGlass };
        gridWrap.Controls.Add(_gridConsultas);

        card.Controls.Add(gridWrap);
        card.Controls.Add(header);
        panel.Controls.Add(card);
    }

    private void RefreshConsultasGrid()
    {
        if (_gridConsultas == null) return;
        string q = _txtSearchHistory?.Text.Trim().ToLowerInvariant() ?? "";
        string origin = _cmbFilterOrigin?.SelectedItem?.ToString() ?? "Todos";

        using var db = new AppDbContext();
        var query = db.RegistrosCifrados.AsNoTracking().AsQueryable();

        if (origin != "Todos")
            query = query.Where(r => r.Origen == origin);

        var list = query
            .OrderByDescending(r => r.FechaOperacion)
            .ThenByDescending(r => r.Id)
            .ToList()
            .Where(r => string.IsNullOrEmpty(q) ||
                        r.NombreArchivo.ToLowerInvariant().Contains(q) ||
                        r.AlgoritmoCodigo.ToLowerInvariant().Contains(q) ||
                        r.PacketId.ToLowerInvariant().Contains(q) ||
                        r.NodoRaiz.ToLowerInvariant().Contains(q))
            .Select(r => new
            {
                r.Id,
                PacketId = r.PacketId.Length > 12 ? r.PacketId[..12] + "..." : r.PacketId,
                Archivo = r.NombreArchivo,
                Algoritmo = r.AlgoritmoCodigo,
                NodoOrigen = r.NodoRaiz,
                RutaSaltos = string.Join(" → ", V2PacketZipService.TryDeserializeHops(r.RutaSaltosJson)),
                r.Origen,
                Fecha = r.FechaOperacion.ToString("yyyy-MM-dd HH:mm:ss")
            })
            .ToList();

        _gridConsultas.DataSource = null;
        _gridConsultas.DataSource = list;
    }

    private RegistroCifrado? GetSelectedRegistro()
    {
        if (_gridConsultas.SelectedRows.Count == 0) return null;
        int id = Convert.ToInt32(_gridConsultas.SelectedRows[0].Cells["Id"].Value);
        using var db = new AppDbContext();
        return db.RegistrosCifrados.AsNoTracking().FirstOrDefault(r => r.Id == id);
    }

    private void LoadSelectedHistoryRecord()
    {
        var r = GetSelectedRegistro();
        if (r == null) return;

        _activeRecord = r;
        _relaySourceZipPath = null;
        _isFromNetworkUntrusted = string.Equals(r.Origen, "Recibido", StringComparison.OrdinalIgnoreCase);
        _currentBytes = Convert.FromBase64String(r.BytesCifrados);
        _currentFileName = r.NombreArchivo;
        _currentExtension = r.Extension;
        _isShowingEncrypted = !string.Equals(r.Origen, "Resultado", StringComparison.OrdinalIgnoreCase);
        _binarySummaryReport = null;
        _lastSavedDecryptedPath = null;

        _relayProducerNode = r.NodoRaiz;
        _relayHopHistory = V2PacketZipService.TryDeserializeHops(r.RutaSaltosJson);
        HideVerificationBanner();

        SelectAlgorithmInCombo(r.AlgoritmoCodigo);
        UpdateMetadataPanel(r, !string.IsNullOrWhiteSpace(r.FirmaRaizBase64), !string.IsNullOrWhiteSpace(r.FirmaRaizBase64));

        if (_isShowingEncrypted)
            _hologram.TriggerEncryptAnimation(r.AlgoritmoCodigo);
        else
            _hologram.TriggerDecryptAnimation(r.AlgoritmoCodigo);

        if (r.AlgoritmoCodigo == "LSBSTEGO") SetViewerMode("IMG");
        else RenderCurrentBytesInViewer();

        SwitchView("dashboard");
    }

    private void SelectAlgorithmInCombo(string code)
    {
        for (int i = 0; i < _cmbAlgorithm.Items.Count; i++)
        {
            if (_cmbAlgorithm.Items[i] is CryptoAlgorithmInfo info &&
                string.Equals(info.Code, code, StringComparison.OrdinalIgnoreCase))
            {
                _cmbAlgorithm.SelectedIndex = i;
                break;
            }
        }
    }

    private void BuildNetworkView()
    {
        var panel = new Panel { Dock = DockStyle.Fill, BackColor = HologramTheme.BackgroundBase, Visible = false };
        _views["network"] = panel;
        _viewHost.Controls.Add(panel);

        var card = new GlassPanel { Dock = DockStyle.Fill, CornerRadius = 18, Padding = new Padding(18) };

        // Recuadro de IP Activa ubicado exclusivamente dentro de Red de Nodos
        var networkViewIpCard = CreateNetworkViewIpCardControl();

        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 2,
            Padding = new Padding(0, 6, 0, 0),
            BackColor = HologramTheme.PanelGlass
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        header.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var titleStack = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = HologramTheme.PanelGlass
        };
        string netTitle = NodeRuntimeState.IsV2
            ? "Directorio de Nodos v2.0 (UDP 5099 • Escaneo /22 • Puertos 5000–5020 • TOFU)"
            : "Directorio de Nodos v1.0 (Escaneo Subred /22 • Puertos 5000–5020 • Localhost)";

        string netSub = NodeRuntimeState.IsV2
            ? "Monitor automático cada 30s (/24 + ScanHosts), escaneo /22 en LAN, beacons CC-BEACON UDP 5099, fijado TOFU y diagnóstico de 3 capas"
            : "Interoperabilidad dual ModuloCrypto v1.0 / CentroCiberseguridad v1 y diagnóstico de conectividad de 3 capas";

        var lblTitle = new Label
        {
            Text = netTitle,
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = HologramTheme.TextPrimary,
            Dock = DockStyle.Top,
            AutoSize = true,
            BackColor = HologramTheme.PanelGlass
        };
        var lblSub = new Label
        {
            Text = netSub,
            Font = HologramTheme.FontBody(8.8f),
            ForeColor = HologramTheme.TextSecondary,
            Dock = DockStyle.Top,
            AutoSize = true,
            Padding = new Padding(0, 2, 0, 2),
            BackColor = HologramTheme.PanelGlass
        };
        titleStack.Controls.Add(lblSub);
        titleStack.Controls.Add(lblTitle);

        var netBtnFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            Padding = new Padding(0, 8, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        var btnTestConn = new NeonButton
        {
            Text = "🧪 Probar Conexión (Ping + HTTP)",
            Variant = NeonButtonVariant.Primary,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnTestConn.FitToText(minWidth: 235, height: 38);
        btnTestConn.Click += async (_, _) =>
        {
            btnTestConn.Enabled = false;
            btnTestConn.Text = "Diagnosticando...";
            btnTestConn.FitToText(minWidth: 235, height: 38);
            try
            {
                await HandleRunConnectivityDiagnosticAsync();
            }
            finally
            {
                if (!btnTestConn.IsDisposed)
                {
                    btnTestConn.Text = "🧪 Probar Conexión (Ping + HTTP)";
                    btnTestConn.FitToText(minWidth: 235, height: 38);
                    btnTestConn.Enabled = true;
                }
            }
        };

        var btnPingAll = new NeonButton
        {
            Text = "📡 Ping 8 Nodos",
            Variant = NeonButtonVariant.Cyan,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnPingAll.FitToText(minWidth: 145, height: 38);
        btnPingAll.Click += async (_, _) =>
        {
            btnPingAll.Enabled = false;
            btnPingAll.Text = "Verificando...";
            try
            {
                foreach (var peer in NodeRuntimeState.NetworkPeers)
                {
                    if (NodeRuntimeState.IsV2)
                        await V2NetworkClient.PingNodeAsync(peer, customTimeoutMs: 600);
                    else
                        await V1NetworkClient.PingNodeAsync(peer, customTimeoutMs: 700);
                }
                RefreshNetworkGrid();
            }
            finally
            {
                if (!btnPingAll.IsDisposed)
                {
                    btnPingAll.Text = "📡 Ping 8 Nodos";
                    btnPingAll.FitToText(minWidth: 145, height: 38);
                    btnPingAll.Enabled = true;
                }
            }
        };

        var btnConfirmTofu = new NeonButton
        {
            Text = "🛡 Confirmar Huella TOFU",
            Variant = NeonButtonVariant.Success,
            Margin = new Padding(0, 2, 8, 2),
            Visible = NodeRuntimeState.IsV2
        };
        btnConfirmTofu.FitToText(minWidth: 180, height: 38);
        btnConfirmTofu.Click += (_, _) => HandleConfirmSelectedPeerTofu();

        var btnScanLocalhost = new NeonButton
        {
            Text = "💻 Escanear Localhost",
            Variant = NeonButtonVariant.Secondary,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnScanLocalhost.FitToText(minWidth: 170, height: 38);
        btnScanLocalhost.Click += async (_, _) =>
        {
            btnScanLocalhost.Enabled = false;
            btnScanLocalhost.Text = "Escaneando 127.0.0.1...";
            try
            {
                List<PeerNode> found = NodeRuntimeState.IsV2
                    ? await V2NetworkClient.ScanLocalhostPortsAsync(5000, 5020)
                    : await V1NetworkClient.ScanLocalhostPortsAsync(5000, 5020);

                int integrated = IntegrateDiscoveredPeers(found);
                RefreshNetworkGrid();
                RefreshTargetPeerCombo();

                HologramDialog.ShowInfo(this,
                    $"Escaneo de Localhost 5000–5020 (v{NodeRuntimeState.ProtocolVersion}) completado.\n" +
                    $"• Nodos detectados: {found.Count}\n" +
                    $"• Nodos actualizados en directorio: {integrated}",
                    $"Descubrimiento Localhost v{NodeRuntimeState.ProtocolVersion}");
            }
            finally
            {
                if (!btnScanLocalhost.IsDisposed)
                {
                    btnScanLocalhost.Text = "💻 Escanear Localhost";
                    btnScanLocalhost.FitToText(minWidth: 170, height: 38);
                    btnScanLocalhost.Enabled = true;
                }
            }
        };

        var btnScanLan = new NeonButton
        {
            Text = "🔍 Auto-Descubrir LAN",
            Variant = NeonButtonVariant.Secondary,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnScanLan.FitToText(minWidth: 175, height: 38);
        btnScanLan.Click += async (_, _) =>
        {
            btnScanLan.Enabled = false;
            var scanPlan = NetworkAddressService.ComputeSubnetScanPlan(NodeRuntimeState.LocalIpAddress, NodeRuntimeState.LocalSubnetMask);
            btnScanLan.Text = $"Escaneando /{scanPlan.EffectivePrefixLength}...";
            try
            {
                List<PeerNode> found;
                if (NodeRuntimeState.IsV2)
                {
                    var (f, _) = await V2NetworkClient.ScanLanSubnetAsync(
                        NodeRuntimeState.LocalIpAddress,
                        NodeRuntimeState.LocalSubnetMask,
                        startPort: 5000,
                        endPort: 5020,
                        isAutomaticTrigger: false);
                    found = f;
                }
                else
                {
                    found = await V1NetworkClient.ScanLanSubnetAsync(
                        NodeRuntimeState.LocalIpAddress,
                        NodeRuntimeState.LocalSubnetMask,
                        startPort: 5000,
                        endPort: 5020);
                }

                int integrated = IntegrateDiscoveredPeers(found);
                RefreshNetworkGrid();
                RefreshTargetPeerCombo();

                int scanHostsCount = NetworkAddressService.LoadScanHosts().Count;
                HologramDialog.ShowInfo(this,
                    $"Escaneo HTTP en subred /{scanPlan.EffectivePrefixLength} (máscara real /{scanPlan.PrefixLength}, {scanPlan.NetworkAddress} .. {scanPlan.BroadcastAddress}) completado.\n" +
                    $"• Hosts escaneados: {scanPlan.SubnetHosts.Count} IP(s) + {scanHostsCount} ScanHost(s) fijo(s) (puertos 5000–5020)\n" +
                    $"• Nodos v{NodeRuntimeState.ProtocolVersion} detectados: {found.Count}\n" +
                    $"• Nodos integrados en directorio: {integrated}",
                    $"Escaneo Subred LAN v{NodeRuntimeState.ProtocolVersion}");
            }
            finally
            {
                if (!btnScanLan.IsDisposed)
                {
                    btnScanLan.Text = "🔍 Auto-Descubrir LAN";
                    btnScanLan.FitToText(minWidth: 175, height: 38);
                    btnScanLan.Enabled = true;
                }
            }
        };

        netBtnFlow.Controls.AddRange(new Control[] { btnTestConn, btnPingAll, btnConfirmTofu, btnScanLocalhost, btnScanLan });

        header.Controls.Add(titleStack, 0, 0);
        header.Controls.Add(netBtnFlow, 0, 1);

        var editBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            Padding = new Padding(0, 10, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        var lblIp = new Label
        {
            Text = "IP del Nodo Seleccionado:",
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            Margin = new Padding(0, 9, 8, 4),
            Font = HologramTheme.FontBody(9.2f),
            BackColor = HologramTheme.PanelGlass
        };
        _txtEditPeerIp = HologramTheme.CreateDarkTextBox();
        _txtEditPeerIp.Size = new Size(180, 28);
        _txtEditPeerIp.Margin = new Padding(0, 5, 14, 4);

        var lblPort = new Label
        {
            Text = "Puerto:",
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            Margin = new Padding(0, 9, 8, 4),
            Font = HologramTheme.FontBody(9.2f),
            BackColor = HologramTheme.PanelGlass
        };
        _txtEditPeerPort = HologramTheme.CreateDarkTextBox();
        _txtEditPeerPort.Size = new Size(80, 28);
        _txtEditPeerPort.Margin = new Padding(0, 5, 14, 4);
        _txtEditPeerPort.Text = NodeRuntimeState.ApiPort.ToString();

        var btnSavePeer = new NeonButton
        {
            Text = "💾 Guardar IP",
            Variant = NeonButtonVariant.Primary,
            Margin = new Padding(0, 2, 8, 2)
        };
        btnSavePeer.FitToText(minWidth: 150, height: 36);
        btnSavePeer.Click += async (_, _) =>
        {
            if (_gridPeers.SelectedRows.Count == 0) return;
            string nodeId = _gridPeers.SelectedRows[0].Cells["NodeId"].Value?.ToString() ?? "";
            var peer = NodeRuntimeState.NetworkPeers.FirstOrDefault(p => p.NodeId == nodeId);
            if (peer == null) return;
            peer.IpAddress = _txtEditPeerIp.Text.Trim();
            if (int.TryParse(_txtEditPeerPort.Text.Trim(), out int port) && port > 0 && port < 65536)
                peer.Port = port;
            peer.Source = "manual";

            btnSavePeer.Enabled = false;
            try
            {
                if (NodeRuntimeState.IsV2)
                {
                    await V2NetworkClient.PingNodeAsync(peer, customTimeoutMs: 900);
                    AppDbContext.UpsertTrustedPeer(peer);
                }
                else
                {
                    await V1NetworkClient.PingNodeAsync(peer, customTimeoutMs: 900);
                }
                RefreshNetworkGrid();
                RefreshTargetPeerCombo();
            }
            finally
            {
                if (!btnSavePeer.IsDisposed) btnSavePeer.Enabled = true;
            }
        };

        var lblScanHosts = new Label
        {
            Text = "IPs fijas (ScanHosts):",
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            Margin = new Padding(12, 9, 6, 4),
            Font = HologramTheme.FontBody(9.0f),
            BackColor = HologramTheme.PanelGlass
        };
        var txtScanHosts = HologramTheme.CreateDarkTextBox();
        txtScanHosts.Size = new Size(215, 28);
        txtScanHosts.Margin = new Padding(0, 5, 8, 4);
        txtScanHosts.PlaceholderText = "192.168.1.50, 10.10.5.12:5006";
        txtScanHosts.Text = string.Join(", ", NetworkAddressService.LoadScanHosts());

        var btnSaveScanHosts = new NeonButton
        {
            Text = "📌 Guardar Hosts",
            Variant = NeonButtonVariant.Secondary,
            Margin = new Padding(0, 2, 4, 2)
        };
        btnSaveScanHosts.FitToText(minWidth: 138, height: 36);
        btnSaveScanHosts.Click += async (_, _) =>
        {
            var parsedHosts = NetworkAddressService.ParseScanHostsCsv(txtScanHosts.Text);
            var savedHosts = NetworkAddressService.SaveScanHosts(parsedHosts);
            txtScanHosts.Text = string.Join(", ", savedHosts);

            btnSaveScanHosts.Enabled = false;
            try
            {
                await RunPeriodicNetworkMonitorTickAsync();
                HologramDialog.ShowSuccess(this,
                    savedHosts.Count > 0
                        ? $"Se guardaron {savedHosts.Count} host(s) fijo(s) y se sondearon inmediatamente:\n{string.Join(", ", savedHosts)}"
                        : "Lista de ScanHosts limpiada correctamente.",
                    "ScanHosts Persistente");
            }
            finally
            {
                if (!btnSaveScanHosts.IsDisposed) btnSaveScanHosts.Enabled = true;
            }
        };

        editBar.Controls.AddRange(new Control[]
        {
            lblIp, _txtEditPeerIp, lblPort, _txtEditPeerPort, btnSavePeer,
            lblScanHosts, txtScanHosts, btnSaveScanHosts
        });

        _gridPeers = new DataGridView { Dock = DockStyle.Fill };
        HologramTheme.StyleDataGrid(_gridPeers);
        _gridPeers.SelectionChanged += (_, _) =>
        {
            if (_gridPeers.SelectedRows.Count == 0) return;
            string nodeId = _gridPeers.SelectedRows[0].Cells["NodeId"].Value?.ToString() ?? "";
            var peer = NodeRuntimeState.NetworkPeers.FirstOrDefault(p => p.NodeId == nodeId);
            if (peer != null)
            {
                _txtEditPeerIp.Text = peer.IpAddress;
                _txtEditPeerPort.Text = peer.Port.ToString();
            }
        };
        _gridPeers.CellFormatting += (_, e) =>
        {
            string colName = _gridPeers.Columns[e.ColumnIndex].Name;
            if (colName == "Estado" && e.Value is string s)
            {
                e.CellStyle!.ForeColor = s.Contains("BLOQUEADO") || s.Contains("CAMBIADA") ? HologramTheme.Danger :
                                         s.Contains("Online") ? HologramTheme.Success : HologramTheme.TextSecondary;
            }
            else if (colName == "ConfianzaTOFU" && e.Value is string tofu)
            {
                e.CellStyle!.ForeColor = tofu.Contains("CAMBIADA") ? HologramTheme.Danger :
                                         tofu.Contains("Fijada") || tofu.Contains("Activa") ? HologramTheme.Success : HologramTheme.Warning;
            }
        };

        var gridWrap = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 10, 0, 0), BackColor = HologramTheme.PanelGlass };
        gridWrap.Controls.Add(_gridPeers);

        card.Controls.Add(gridWrap);
        card.Controls.Add(editBar);
        card.Controls.Add(header);
        card.Controls.Add(networkViewIpCard);
        panel.Controls.Add(card);
    }

    private async Task HandleRunConnectivityDiagnosticAsync()
    {
        string targetIp = _txtEditPeerIp.Text.Trim();
        int targetPort = int.TryParse(_txtEditPeerPort.Text.Trim(), out int p) && p > 0 && p < 65536
            ? p
            : NodeRuntimeState.ApiPort;

        PeerNode? selectedPeer = null;
        if (_gridPeers.SelectedRows.Count > 0)
        {
            string nodeId = _gridPeers.SelectedRows[0].Cells["NodeId"].Value?.ToString() ?? "";
            selectedPeer = NodeRuntimeState.NetworkPeers.FirstOrDefault(x => x.NodeId == nodeId);
            if (string.IsNullOrWhiteSpace(targetIp) && selectedPeer != null)
            {
                targetIp = selectedPeer.IpAddress;
                targetPort = selectedPeer.Port;
            }
        }

        if (string.IsNullOrWhiteSpace(targetIp))
            targetIp = "127.0.0.1";

        var report = await ConnectivityDiagnostics.RunFullDiagnosticAsync(
            targetIp,
            targetPort,
            NodeRuntimeState.ActiveProtocolVersion);

        if (selectedPeer != null)
        {
            selectedPeer.IpAddress = targetIp;
            selectedPeer.Port = targetPort;
            if (report.HttpApiSuccess && !report.HasVersionMismatch)
            {
                if (NodeRuntimeState.IsV2)
                    await V2NetworkClient.PingNodeAsync(selectedPeer, customTimeoutMs: 1200);
                else
                    await V1NetworkClient.PingNodeAsync(selectedPeer, customTimeoutMs: 1200);
            }
            else
            {
                selectedPeer.Status = "offline";
                selectedPeer.LastLatency = report.TcpPortOpen ? $"{report.TcpConnectMs} ms (TCP)" : "Inalcanzable";
            }
            RefreshNetworkGrid();
        }

        string diagTitle = $"Diagnóstico de Conectividad — {report.SummaryTitle}";
        if (report.HasVersionMismatch || (!report.TcpPortOpen && report.IcmpPingSuccess))
            HologramDialog.ShowWarning(this, report.FullFormattedReport, diagTitle);
        else if (report.HttpApiSuccess)
            HologramDialog.ShowInfo(this, report.FullFormattedReport, diagTitle);
        else
            HologramDialog.ShowError(this, report.FullFormattedReport, diagTitle);
    }

    private void HandleConfirmSelectedPeerTofu()
    {
        if (!NodeRuntimeState.IsV2) return;
        if (_gridPeers.SelectedRows.Count == 0) return;
        string nodeId = _gridPeers.SelectedRows[0].Cells["NodeId"].Value?.ToString() ?? "";
        var peer = NodeRuntimeState.NetworkPeers.FirstOrDefault(p => p.NodeId == nodeId);
        if (peer == null) return;

        if (string.IsNullOrWhiteSpace(peer.CertThumbprint))
        {
            HologramDialog.ShowInfo(this,
                $"El nodo {peer.NodeId} aún no ha anunciado un certificado X.509.\nEjecuta primero [🧪 Probar Conexión] o [📡 Ping 8 Nodos].",
                "TOFU — Sin Huella");
            return;
        }

        string msg = peer.HasThumbprintMismatch
            ? $"🚨 ADVERTENCIA DE SEGURIDAD TOFU 🚨\n\n" +
              $"El nodo {peer.NodeId} ({peer.BaseUrl}) cambió su huella X.509:\n" +
              $"• Huella Anterior Fijada : {peer.PinnedThumbprintSha256}\n" +
              $"• Nueva Huella Presentada: {peer.CertThumbprint}\n\n" +
              $"¿Confirmas que el equipo {peer.NodeId} regeneró legítimamente su certificado y deseas desbloquearlo fijando la nueva huella?"
            : $"Confirmación TOFU (Trust On First Use) para {peer.NodeId} ({peer.BaseUrl}):\n\n" +
              $"• Huella SHA-256 (64 HEX):\n{peer.CertThumbprint}\n\n" +
              $"¿Deseas fijar esta huella como confiable en SQLite (TrustedPeers)?";

        if (HologramDialog.ShowQuestion(
            this,
            msg,
            $"Confirmar TOFU — {peer.NodeId}",
            includeCancel: false,
            iconType: peer.HasThumbprintMismatch ? HologramDialogType.Warning : HologramDialogType.Question) == DialogResult.Yes)
        {
            V2NetworkClient.ConfirmPeerTofu(peer);
            _alertedTofuMismatches.Remove(peer.NodeId);
            RefreshNetworkGrid();
        }
    }

    private static int IntegrateDiscoveredPeers(List<PeerNode> discovered)
    {
        int count = 0;
        foreach (var d in discovered)
        {
            var existing = NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
                p.NodeId.Equals(d.NodeId, StringComparison.OrdinalIgnoreCase));

            if (existing != null)
            {
                existing.IpAddress = d.IpAddress;
                existing.Port = d.Port;
                if (d.HttpsPort.HasValue)
                    existing.HttpsPort = d.HttpsPort;
                existing.Source = d.Source;
                existing.LastLatency = d.LastLatency;
                existing.CertThumbprint = d.CertThumbprint;
                existing.CertificatePem = d.CertificatePem;
                if (!string.IsNullOrWhiteSpace(d.AlgorithmsJson) && d.AlgorithmsJson != "[]")
                    existing.AlgorithmsJson = d.AlgorithmsJson;
                if (!string.IsNullOrWhiteSpace(d.RoleLabel))
                    existing.RoleLabel = d.RoleLabel;
                existing.HasThumbprintMismatch = d.HasThumbprintMismatch;
                existing.Status = d.Status;
                existing.LastSeenUtc = DateTime.UtcNow;
                if (NodeRuntimeState.IsV2)
                    AppDbContext.UpsertTrustedPeer(existing);
                count++;
            }
            else
            {
                NodeRuntimeState.NetworkPeers.Add(d);
                if (NodeRuntimeState.IsV2)
                    AppDbContext.UpsertTrustedPeer(d);
                count++;
            }
        }
        return count;
    }

    private void RefreshNetworkGrid()
    {
        if (_gridPeers == null) return;
        _gridPeers.DataSource = NodeRuntimeState.NetworkPeers.Select(p => new
        {
            p.NodeId,
            Rol = p.RoleLabel,
            Protocolo = p.ProtocolType,
            Origen = p.Source,
            Endpoint = p.BaseUrl,
            Estado = p.HasThumbprintMismatch ? "⛔ HUELLA CAMBIADA" : (p.IsOnline ? "● Online" : "● Offline"),
            ConfianzaTOFU = NodeRuntimeState.IsV2
                ? (p.HasThumbprintMismatch ? "⛔ HUELLA CAMBIADA" : (p.IsConfirmed ? "✓ Fijada (TOFU)" : "⚠ Pendiente Confirmar"))
                : "✓ X.509 Dual Activa",
            Latencia = p.LastLatency,
            HuellaSHA256 = string.IsNullOrWhiteSpace(p.CertThumbprint)
                ? "Sin verificar"
                : (p.CertThumbprint.Length > 16 ? p.CertThumbprint[..16] + "..." : p.CertThumbprint)
        }).ToList();
    }

    private void BuildSettingsView()
    {
        var panel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = HologramTheme.BackgroundBase,
            AutoScroll = true,
            Visible = false
        };
        _views["settings"] = panel;
        _viewHost.Controls.Add(panel);

        var rootStack = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 2,
            BackColor = HologramTheme.BackgroundBase
        };
        rootStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        rootStack.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rootStack.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 365,
            ColumnCount = 2,
            RowCount = 1,
            Margin = new Padding(0, 0, 0, 14),
            BackColor = HologramTheme.BackgroundBase
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));

        var leftCard = new GlassPanel { Dock = DockStyle.Fill, CornerRadius = 18, Padding = new Padding(20), Margin = new Padding(0, 0, 10, 0) };
        var lblCertTitle = new Label
        {
            Text = $"Identidad {NodeRuntimeState.CurrentNodeId} & Certificado X.509 v{NodeRuntimeState.ProtocolVersion} (DPAPI)",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            ForeColor = HologramTheme.HologramCyan,
            Dock = DockStyle.Top,
            Height = 34,
            BackColor = HologramTheme.PanelGlass
        };
        _txtSettingsCertInfo = HologramTheme.CreateDarkTextBox(multiline: true, readOnly: true, mono: true);
        _txtSettingsCertInfo.Dock = DockStyle.Fill;

        var btnRegen = new NeonButton
        {
            Text = "🔄 Regenerar Certificado X.509 RSA-2048",
            Variant = NeonButtonVariant.Primary,
            Dock = DockStyle.Bottom,
            Height = 42
        };
        btnRegen.Click += async (_, _) =>
        {
            var newCert = _runtime.RegenerateCertificate();
            RefreshSettingsStats();
            await _runtime.AnnouncePresenceAsync();
            HologramDialog.ShowSuccess(this,
                $"Nuevo certificado X.509 RSA-2048 generado para v{NodeRuntimeState.ProtocolVersion}:\n{newCert.Subject}",
                $"Certificado X.509 v{NodeRuntimeState.ProtocolVersion} — {NodeRuntimeState.CurrentNodeId}");
        };

        var certSpacer = new Panel { Dock = DockStyle.Bottom, Height = 10, BackColor = HologramTheme.PanelGlass };
        leftCard.Controls.Add(_txtSettingsCertInfo);
        leftCard.Controls.Add(certSpacer);
        leftCard.Controls.Add(btnRegen);
        leftCard.Controls.Add(lblCertTitle);

        var rightCard = new GlassPanel { Dock = DockStyle.Fill, CornerRadius = 18, Padding = new Padding(20), Margin = new Padding(10, 0, 0, 0) };
        var lblDbTitle = new Label
        {
            Text = "SQLite (Modo WAL / TOFU / Anti-Replay) & Holograma",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            ForeColor = HologramTheme.HologramViolet,
            Dock = DockStyle.Top,
            Height = 34,
            BackColor = HologramTheme.PanelGlass
        };

        _lblSettingsDbStats = new Label
        {
            Dock = DockStyle.Top,
            Height = 165,
            Font = HologramTheme.FontMono(8.8f),
            ForeColor = HologramTheme.TextPrimary,
            Padding = new Padding(0, 6, 0, 6),
            BackColor = HologramTheme.PanelGlass
        };

        var lblHoloTest = new Label
        {
            Text = "PRUEBA RÁPIDA DE ESTADOS DEL HOLOGRAMA 3D:",
            Dock = DockStyle.Top,
            Height = 26,
            Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
            ForeColor = HologramTheme.HologramCyan,
            BackColor = HologramTheme.PanelGlass
        };

        var testFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            Padding = new Padding(0, 4, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        var btnTestIdle = new NeonButton { Text = "1. Reposo (Azul)", Variant = NeonButtonVariant.Cyan, Margin = new Padding(0, 2, 8, 6) };
        btnTestIdle.FitToText(minWidth: 165, height: 36);
        btnTestIdle.Click += (_, _) => { _hologram.SetIdle(string.Empty); SwitchView("dashboard"); };

        var btnTestLock = new NeonButton { Text = "2. Cifrar (Rojo)", Variant = NeonButtonVariant.Danger, Margin = new Padding(0, 2, 8, 6) };
        btnTestLock.FitToText(minWidth: 165, height: 36);
        btnTestLock.Click += (_, _) => { _hologram.TriggerEncryptAnimation("AESGCM"); SwitchView("dashboard"); };

        var btnTestUnlock = new NeonButton { Text = "3. Descifrar (Verde)", Variant = NeonButtonVariant.Success, Margin = new Padding(0, 2, 0, 6) };
        btnTestUnlock.FitToText(minWidth: 185, height: 36);
        btnTestUnlock.Click += (_, _) => { _hologram.TriggerDecryptAnimation("AESGCM"); SwitchView("dashboard"); };

        testFlow.Controls.AddRange(new Control[] { btnTestIdle, btnTestLock, btnTestUnlock });

        rightCard.Controls.Add(testFlow);
        rightCard.Controls.Add(lblHoloTest);
        rightCard.Controls.Add(_lblSettingsDbStats);
        rightCard.Controls.Add(lblDbTitle);

        grid.Controls.Add(leftCard, 0, 0);
        grid.Controls.Add(rightCard, 1, 0);

        // Panel de Control Remoto por Telegram Bot (@Cryto444_bot)
        var telegramCard = new GlassPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            CornerRadius = 18,
            NeonBorderGlow = true,
            BorderColor = HologramTheme.HologramCyan,
            Padding = new Padding(20),
            Margin = new Padding(0)
        };

        var tgLayout = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            BackColor = HologramTheme.PanelGlass
        };

        var tgHeaderFlow = new FlowLayoutPanel
        {
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            BackColor = HologramTheme.PanelGlass,
            Margin = new Padding(0, 0, 0, 10)
        };

        var lblTgTitle = new Label
        {
            Text = "🤖 Control Remoto por Telegram (@Cryto444_bot)",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            ForeColor = HologramTheme.HologramCyan,
            AutoSize = true,
            Margin = new Padding(0, 0, 16, 4),
            BackColor = HologramTheme.PanelGlass
        };

        _lblTelegramStatus = new Label
        {
            Text = "● Estado: Desactivado",
            Font = new Font("Segoe UI Semibold", 10f, FontStyle.Bold),
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            Margin = new Padding(0, 3, 0, 4),
            BackColor = HologramTheme.PanelGlass
        };

        tgHeaderFlow.Controls.Add(lblTgTitle);
        tgHeaderFlow.Controls.Add(_lblTelegramStatus);
        tgLayout.Controls.Add(tgHeaderFlow);

        var tgTokenRow = new FlowLayoutPanel
        {
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            BackColor = HologramTheme.PanelGlass,
            Margin = new Padding(0, 0, 0, 10)
        };

        var lblToken = new Label
        {
            Text = "Bot Token (cifrado con DPAPI):",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = HologramTheme.TextPrimary,
            AutoSize = true,
            Padding = new Padding(0, 8, 8, 0),
            BackColor = HologramTheme.PanelGlass
        };

        _txtTelegramToken = HologramTheme.CreateDarkTextBox(multiline: false, readOnly: false, mono: true);
        _txtTelegramToken.UseSystemPasswordChar = true;
        _txtTelegramToken.Width = 340;
        _txtTelegramToken.Height = 34;
        _txtTelegramToken.Margin = new Padding(0, 2, 10, 2);

        var btnSaveToken = new NeonButton
        {
            Text = "💾 Guardar Token",
            Variant = NeonButtonVariant.Primary,
            Margin = new Padding(0, 0, 8, 0)
        };
        btnSaveToken.FitToText(minWidth: 160, height: 36);
        btnSaveToken.Click += async (_, _) =>
        {
            string rawToken = _txtTelegramToken.Text.Trim();
            if (string.IsNullOrWhiteSpace(rawToken))
            {
                HologramDialog.ShowWarning(this, "Ingresa el Bot Token de Telegram antes de guardar.", "Telegram Bot");
                return;
            }

            btnSaveToken.Enabled = false;
            try
            {
                var (ok, botUsername, msg) = await TelegramBotBridgeService.Instance.ValidateTokenAsync(rawToken);
                if (!ok)
                {
                    HologramDialog.ShowError(this, msg, "Validación de Token Telegram");
                    return;
                }

                var settings = TelegramConfigStore.Load();
                settings.BotToken = rawToken;
                TelegramConfigStore.Save(settings);

                if (settings.Enabled)
                {
                    await TelegramBotBridgeService.Instance.StopAsync();
                    await TelegramBotBridgeService.Instance.StartAsync();
                }

                RefreshTelegramSettingsUi();
                HologramDialog.ShowSuccess(this,
                    $"Token guardado de forma segura con Windows DPAPI.\nBot verificado: {botUsername ?? "@Cryto444_bot"}",
                    "Token Guardado (DPAPI)");
            }
            finally
            {
                if (!btnSaveToken.IsDisposed) btnSaveToken.Enabled = true;
            }
        };

        tgTokenRow.Controls.Add(lblToken);
        tgTokenRow.Controls.Add(_txtTelegramToken);
        tgTokenRow.Controls.Add(btnSaveToken);
        tgLayout.Controls.Add(tgTokenRow);

        _lblTelegramPairing = new Label
        {
            Text = "Dispositivo vinculado: Ninguno (requiere emparejamiento con código único)",
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
            BackColor = HologramTheme.PanelGlass
        };
        tgLayout.Controls.Add(_lblTelegramPairing);

        var tgBtnRow = new FlowLayoutPanel
        {
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            BackColor = HologramTheme.PanelGlass,
            Margin = new Padding(0, 0, 0, 10)
        };

        var btnPairPhone = new NeonButton
        {
            Text = "🔗 Vincular Celular",
            Variant = NeonButtonVariant.Cyan,
            Margin = new Padding(0, 2, 8, 4)
        };
        btnPairPhone.FitToText(minWidth: 165, height: 36);
        btnPairPhone.Click += async (_, _) =>
        {
            var settings = TelegramConfigStore.Load();
            if (string.IsNullOrWhiteSpace(settings.BotToken))
            {
                HologramDialog.ShowWarning(this,
                    "Guarda primero un Bot Token válido de Telegram antes de vincular tu celular.",
                    "Vincular Celular");
                return;
            }

            if (!settings.Enabled)
            {
                settings.Enabled = true;
                TelegramConfigStore.Save(settings);
            }
            await TelegramBotBridgeService.Instance.StartAsync();

            var (code, expiresUtc) = TelegramBotBridgeService.Instance.GeneratePairingCode();
            RefreshTelegramSettingsUi();

            HologramDialog.ShowInfo(this,
                $"Código temporal de un solo uso (expira en 3 min, a las {expiresUtc.ToLocalTime():HH:mm:ss}):\n\n" +
                $"          {code}\n\n" +
                $"Pasos en tu celular dentro de Telegram:\n" +
                $"1. Abre el chat de {TelegramBotBridgeService.Instance.BotUsername ?? "@Cryto444_bot"}.\n" +
                $"2. Envía exactamente el mensaje:\n" +
                $"   /vincular {code}\n\n" +
                $"Por seguridad, solo ese ChatId autorizado podrá operar el bot.",
                "Vincular Celular con Telegram");
        };

        var btnUnlinkPhone = new NeonButton
        {
            Text = "🔓 Desvincular",
            Variant = NeonButtonVariant.Danger,
            Margin = new Padding(0, 2, 8, 4)
        };
        btnUnlinkPhone.FitToText(minWidth: 145, height: 36);
        btnUnlinkPhone.Click += async (_, _) =>
        {
            await TelegramBotBridgeService.Instance.UnlinkAsync();
            RefreshTelegramSettingsUi();
            HologramDialog.ShowInfo(this,
                "Se desvinculó el ChatId autorizado y el puente de Telegram quedó desactivado.",
                "Telegram Desvinculado");
        };

        _btnToggleTelegramBot = new NeonButton
        {
            Text = "▶ Activar Bot",
            Variant = NeonButtonVariant.Success,
            Margin = new Padding(0, 2, 8, 4)
        };
        _btnToggleTelegramBot.FitToText(minWidth: 165, height: 36);
        _btnToggleTelegramBot.Click += async (_, _) =>
        {
            var settings = TelegramConfigStore.Load();
            bool targetEnable = !settings.Enabled;
            if (targetEnable && string.IsNullOrWhiteSpace(settings.BotToken))
            {
                HologramDialog.ShowWarning(this,
                    "Configura y guarda primero el Bot Token de Telegram antes de activar el bot.",
                    "Telegram Bot");
                return;
            }

            _btnToggleTelegramBot.Enabled = false;
            try
            {
                await TelegramBotBridgeService.Instance.SetEnabledAsync(targetEnable);
                RefreshTelegramSettingsUi();
            }
            finally
            {
                if (!_btnToggleTelegramBot.IsDisposed) _btnToggleTelegramBot.Enabled = true;
            }
        };

        var btnTestTg = new NeonButton
        {
            Text = "🧪 Probar Notificación",
            Variant = NeonButtonVariant.Secondary,
            Margin = new Padding(0, 2, 0, 4)
        };
        btnTestTg.FitToText(minWidth: 185, height: 36);
        btnTestTg.Click += async (_, _) =>
        {
            btnTestTg.Enabled = false;
            try
            {
                var (ok, msg) = await TelegramBotBridgeService.Instance.TestNotificationAsync();
                if (ok)
                    HologramDialog.ShowSuccess(this, msg, "Prueba de Telegram Exitosa");
                else
                    HologramDialog.ShowWarning(this, msg, "Prueba de Telegram");
            }
            finally
            {
                if (!btnTestTg.IsDisposed) btnTestTg.Enabled = true;
            }
        };

        tgBtnRow.Controls.AddRange(new Control[] { btnPairPhone, btnUnlinkPhone, _btnToggleTelegramBot, btnTestTg });
        tgLayout.Controls.Add(tgBtnRow);

        _chkTelegramSendContent = new CheckBox
        {
            Text = "Enviar texto y archivos descifrados a Telegram (desactivar para enviar solo alertas)",
            AutoSize = true,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = HologramTheme.TextPrimary,
            BackColor = HologramTheme.PanelGlass,
            Margin = new Padding(0, 2, 0, 6)
        };
        _chkTelegramSendContent.CheckedChanged += (_, _) =>
        {
            if (_suppressTelegramToggleEvent) return;
            var settings = TelegramConfigStore.Load();
            settings.SendDecryptedContent = _chkTelegramSendContent.Checked;
            TelegramConfigStore.Save(settings);
        };
        tgLayout.Controls.Add(_chkTelegramSendContent);

        var lblTgPrivacy = new Label
        {
            Text = "Nota de privacidad: la API de Telegram Bot usa cifrado TLS cliente-servidor (no es cifrado de extremo a extremo en nube Telegram). Desmarca la casilla superior si solo deseas notificaciones sin exponer datos descifrados.",
            Font = new Font("Segoe UI", 8.5f),
            ForeColor = HologramTheme.TextSecondary,
            AutoSize = true,
            MaximumSize = new Size(920, 0),
            BackColor = HologramTheme.PanelGlass
        };
        tgLayout.Controls.Add(lblTgPrivacy);

        telegramCard.Controls.Add(tgLayout);

        rootStack.Controls.Add(grid, 0, 0);
        rootStack.Controls.Add(telegramCard, 0, 1);
        panel.Controls.Add(rootStack);

        RefreshTelegramSettingsUi();
    }

    private void RefreshTelegramSettingsUi()
    {
        if (_lblTelegramStatus == null || _lblTelegramPairing == null || _btnToggleTelegramBot == null || _chkTelegramSendContent == null)
            return;

        if (InvokeRequired)
        {
            BeginInvoke(RefreshTelegramSettingsUi);
            return;
        }

        var settings = TelegramConfigStore.Load();
        var rtStatus = TelegramBotBridgeService.Instance.Status;
        string statusText = TelegramBotBridgeService.Instance.StatusText;

        _lblTelegramStatus.Text = $"● Estado: {statusText}";
        _lblTelegramStatus.ForeColor = rtStatus switch
        {
            TelegramRuntimeStatus.Escuchando => HologramTheme.Success,
            TelegramRuntimeStatus.Conectando => HologramTheme.HologramCyan,
            TelegramRuntimeStatus.SinInternet or TelegramRuntimeStatus.ErrorRed => HologramTheme.Danger,
            _ => HologramTheme.TextSecondary
        };

        if (settings.AuthorizedChatId.HasValue)
        {
            string userPart = string.IsNullOrWhiteSpace(settings.AuthorizedUsername)
                ? string.Empty
                : $" ({settings.AuthorizedUsername})";
            _lblTelegramPairing.Text = $"Dispositivo vinculado: ChatId {settings.AuthorizedChatId.Value}{userPart}";
            _lblTelegramPairing.ForeColor = HologramTheme.Success;
        }
        else
        {
            _lblTelegramPairing.Text = "Dispositivo vinculado: Ninguno (pulsa 'Vincular Celular' para generar código de 6 dígitos)";
            _lblTelegramPairing.ForeColor = HologramTheme.Warning;
        }

        if (!_txtTelegramToken.Focused)
            _txtTelegramToken.Text = settings.BotToken;

        _btnToggleTelegramBot.Text = settings.Enabled ? "⏸ Desactivar Bot" : "▶ Activar Bot";
        _btnToggleTelegramBot.Variant = settings.Enabled ? NeonButtonVariant.Danger : NeonButtonVariant.Success;
        _btnToggleTelegramBot.FitToText(minWidth: 165, height: 36);

        _suppressTelegramToggleEvent = true;
        try
        {
            _chkTelegramSendContent.Checked = settings.SendDecryptedContent;
        }
        finally
        {
            _suppressTelegramToggleEvent = false;
        }
    }

    private void RefreshSettingsStats()
    {
        if (_txtSettingsCertInfo == null || _lblSettingsDbStats == null) return;

        NodeRuntimeState.SqliteConnected = AppDbContext.TestConnection(out string diag);
        NodeRuntimeState.SqliteDiagnostic = diag;
        UpdateSqlitePillState();

        _txtSettingsCertInfo.Text = _runtime.GetCertificateDetailsReport(_userFullName, _currentUser.NombreUsuario);

        using var db = new AppDbContext();
        int uCount = db.Usuarios.Count();
        int rCount = db.RegistrosCifrados.Count();
        int sCount = db.SolicitudesEntrantes.Count();
        int sPend = db.SolicitudesEntrantes.Count(s => s.Estado == "Pendiente");
        int tCount = db.TrustedPeers.Count();
        int spCount = db.SeenPackets.Count();
        int kCount = db.AsymmetricKeys.Count();

        _lblSettingsDbStats.Text =
            $"Estado SQLite      : {(NodeRuntimeState.SqliteConnected ? "ONLINE (WAL Activo)" : "ERROR")}\r\n" +
            $"Diagnóstico        : {NodeRuntimeState.SqliteDiagnostic}\r\n" +
            $"Tabla Usuarios     : {uCount} integrante(s) (PBKDF2-SHA256)\r\n" +
            $"Tabla Consultas    : {rCount} registro(s) local(es)\r\n" +
            $"Tabla Solicitudes  : {sCount} total ({sPend} pendiente(s))\r\n" +
            $"Tabla TrustedPeers : {tCount} nodo(s) en directorio TOFU\r\n" +
            $"Tabla SeenPackets  : {spCount} paquete(s) Anti-Replay\r\n" +
            $"Tabla AsymmetricKey: {kCount} par(es) de llave (DPAPI)";

        RefreshTelegramSettingsUi();
    }
}
