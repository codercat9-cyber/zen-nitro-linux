import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtGraphicalEffects 1.15

ApplicationWindow {
    id: window
    visible: true
    // Ширина 460, а не 400.
    //
    // Замер показал: естественная ширина содержимого настроек — 418–434 px
    // (имя подписки + ссылка «удалить», поле ввода + кнопка). Раскладка Qt
    // растягивает элементы, но не сжимает их ниже собственной ширины, поэтому
    // в окне на 400 правый край всех строк молча уезжал за границу.
    // minimumWidth не даёт сузить окно обратно в это состояние.
    width: 460
    height: 700
    minimumWidth: 440
    minimumHeight: 520
    title: qsTr("ZEN NITRO")
    color: "#000000"

    // Background Gradient
    Rectangle {
        anchors.fill: parent
        gradient: Gradient {
            GradientStop { position: 0.0; color: "#000000" }
            GradientStop { position: 1.0; color: "#08080b" }
        }
    }

    StackLayout {
        id: stackLayout
        width: parent.width
        anchors.top: parent.top
        anchors.bottom: navBar.top
        currentIndex: 0

                        // HOME TAB
        Item {
            id: mainTab

            Text {
                text: "ZEN NITRO"
                color: "white"
                font.pixelSize: 18
                font.bold: true
                anchors.top: parent.top
                anchors.topMargin: 30
                anchors.horizontalCenter: parent.horizontalCenter
                font.letterSpacing: 1.5
            }
            
            Text {
                // Формулировки те же, что в Android-версии — интерфейс должен
                // читаться одинаково на всех платформах.
                text: Backend.tunEnabled && Backend.dpiEnabled ? "VPN + DPI-щит"
                      : (Backend.tunEnabled ? "Режим VPN"
                      : (Backend.dpiEnabled ? "Режим DPI-щита" : "Режим не выбран"))
                color: "#8E8E93"
                font.pixelSize: 12
                anchors.top: parent.top
                anchors.topMargin: 60
                anchors.horizontalCenter: parent.horizontalCenter
            }

            // Баннер защиты туннеля (показывается, только если сработала защита)
            Rectangle {
                id: guardBanner
                visible: Backend.guardWarning !== ""
                width: parent.width - 40
                anchors.horizontalCenter: parent.horizontalCenter
                anchors.top: parent.top
                anchors.topMargin: 88
                height: visible ? guardText.implicitHeight + 20 : 0
                color: "#2a1a00"
                border.color: "#ffaa00"
                border.width: 1
                radius: 8
                Text {
                    id: guardText
                    anchors.centerIn: parent
                    width: parent.width - 20
                    text: "🛡️ " + Backend.guardWarning
                    color: "#ffcc55"
                    font.pixelSize: 12
                    wrapMode: Text.Wrap
                    horizontalAlignment: Text.AlignHCenter
                }
            }

            // Central Ring Button (Amnezia Style)
            Item {
                id: connectArea
                width: 280
                height: 280
                anchors.centerIn: parent
                anchors.verticalCenterOffset: -40

                // Аква → кровь. Переход идёт ВЕСЬ этап подключения, а не
                // мгновенно: раньше проверок не было, состояние перескакивало
                // в «готово» за долю секунды, и ни перелива, ни кометы никто
                // не успевал увидеть. Теперь подключение занимает столько,
                // сколько идут настоящие проверки канала и пробоя.
                property color ringColor: Backend.connectionState === 0 ? "#00ffcc" : "#ff2a4b"
                Behavior on ringColor {
                    ColorAnimation {
                        duration: Backend.connectionState === 1 ? 4200 : 900
                        easing.type: Easing.InOutQuad
                    }
                }

                Rectangle {
                    id: outerRing
                    anchors.fill: parent
                    radius: width / 2
                    color: "transparent"
                    border.color: connectArea.ringColor
                    border.width: 2
                    opacity: 0.5
                }

                Rectangle {
                    id: innerRing
                    width: 260
                    height: 260
                    anchors.centerIn: parent
                    radius: width / 2
                    color: "transparent"
                    border.color: connectArea.ringColor
                    border.width: Backend.connectionState === 2 ? 4 : 2

                    Behavior on border.width { NumberAnimation { duration: 300 } }
                }

                // Спиннер-комета. Крутится через RotationAnimator (РЕНДЕР-поток) —
                // не замерзает, пока GUI-поток занят логикой подключения.
                Item {
                    id: runningDash
                    anchors.fill: innerRing
                    visible: Backend.connectionState === 1

                    Canvas {
                        id: spinnerCanvas
                        anchors.fill: parent
                        property color dashColor: connectArea.ringColor
                        onDashColorChanged: requestPaint()
                        onWidthChanged: requestPaint()
                        Component.onCompleted: requestPaint()

                        onPaint: {
                            var ctx = getContext("2d");
                            ctx.reset();
                            var cx = width / 2, cy = height / 2, r = width / 2 - 3;
                            var segs = 18;                 // хвост-комета 270° с затуханием
                            ctx.lineWidth = 6;
                            ctx.lineCap = "round";
                            for (var i = 0; i < segs; i++) {
                                var a0 = (i / segs) * Math.PI * 1.5 - Math.PI / 2;
                                var a1 = ((i + 1) / segs) * Math.PI * 1.5 - Math.PI / 2;
                                ctx.beginPath();
                                ctx.arc(cx, cy, r, a0, a1, false);
                                ctx.globalAlpha = (i + 1) / segs;
                                ctx.strokeStyle = dashColor;
                                ctx.stroke();
                            }
                            ctx.globalAlpha = 1.0;
                        }

                        RotationAnimator on rotation {
                            loops: Animation.Infinite
                            from: 0
                            to: 360
                            duration: 1100
                            running: runningDash.visible
                        }
                    }
                }
                
                Glow {
                    anchors.fill: innerRing
                    radius: Backend.connectionState === 2 ? 30 : 15
                    samples: 40
                    color: connectArea.ringColor
                    source: innerRing
                    spread: 0.1
                    transparentBorder: true
                    Behavior on radius { NumberAnimation { duration: 600 } }
                }

                Text {
                    id: connectLabel
                    anchors.centerIn: parent
                    // При одном лишь щите туннеля НЕТ — и врать об этом нельзя.
                    // Раньше здесь в любом случае писалось «ПОДКЛЮЧЕНО», и
                    // человек считал, что сидит через сервер, хотя весь трафик
                    // шёл со своего адреса, просто пробитый через DPI.
                    text: Backend.connectionState === 2
                            ? (Backend.connKind === 2 ? "ПРОБОЙ АКТИВЕН" : "ПОДКЛЮЧЕНО")
                            : (Backend.connectionState === 1 ? "ПОДКЛЮЧЕНИЕ..." : "ПОДКЛЮЧИТЬ")
                    color: connectArea.ringColor
                    font.bold: true
                    font.pixelSize: Backend.connKind === 2 ? 19 : 22
                    width: parent.width - 60
                    wrapMode: Text.WordWrap
                    horizontalAlignment: Text.AlignHCenter
                    // Пульсация во время подключения (рендер-поток, плавный ping-pong).
                    SequentialAnimation on opacity {
                        loops: Animation.Infinite
                        running: Backend.connectionState === 1
                        onRunningChanged: if (!running) connectLabel.opacity = 1.0
                        OpacityAnimator { from: 1.0; to: 0.4; duration: 650; easing.type: Easing.InOutSine }
                        OpacityAnimator { from: 0.4; to: 1.0; duration: 650; easing.type: Easing.InOutSine }
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    onClicked: {
                        Backend.toggleConnection();
                    }
                    onPressed: connectArea.scale = 0.95
                    onReleased: connectArea.scale = 1.0
                }
                Behavior on scale { NumberAnimation { duration: 100 } }
            }

            // Что проверяется прямо сейчас — под кольцом, как в Android.
            // Пока шло «подключение без проверок», показывать было нечего;
            // теперь здесь по очереди идут ядро, канал, пробой блокировок, DNS.
            Text {
                id: stageText
                anchors.top: connectArea.bottom
                anchors.topMargin: 10
                anchors.horizontalCenter: parent.horizontalCenter
                width: parent.width - 60
                text: Backend.stage
                visible: Backend.stage !== ""
                color: "#8E8E93"
                font.pixelSize: 13
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                elide: Text.ElideRight
            }

            // Внешний адрес, увиденный ЧЕРЕЗ туннель, — доказательство, что
            // трафик реально уходит наружу через сервер, а не мимо него.
            Text {
                anchors.top: stageText.visible ? stageText.bottom : connectArea.bottom
                anchors.topMargin: 10
                anchors.horizontalCenter: parent.horizontalCenter
                text: "выход: " + Backend.exitIp
                visible: Backend.connKind === 1 || Backend.connKind === 3
                         ? Backend.exitIp !== "" : false
                color: "#00ffcc"
                font.pixelSize: 13
            }

            // Bottom Server Card
            Rectangle {
                width: parent.width
                height: 100
                anchors.bottom: parent.bottom
                anchors.horizontalCenter: parent.horizontalCenter
                color: "#131316"
                radius: 20
                
                Rectangle {
                    width: parent.width
                    height: 20
                    anchors.bottom: parent.bottom
                    color: "#131316"
                }

                MouseArea {
                    anchors.fill: parent
                    onClicked: stackLayout.currentIndex = 1 // Go to Settings
                    onPressed: parent.opacity = 0.8
                    onReleased: parent.opacity = 1.0
                }

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 20
                    spacing: 5
                    
                    property var serverParts: Backend.currentServerInfo ? Backend.currentServerInfo.split("\n") : []
                    // При работе ОДНОГО щита карточка не должна показывать
                    // сервер: подключения к нему нет. Раньше показывала — и
                    // выглядело так, будто трафик идёт через ноду.
                    property bool shieldOnly: Backend.connKind === 2
                    property string srvName: shieldOnly
                        ? "🛡️ DPI-щит"
                        : (serverParts.length > 0 && serverParts[0] !== "" ? serverParts[0] : "Выберите сервер...")
                    property string srvSub: shieldOnly
                        ? "Zapret 2 · весь трафик машины · свой IP"
                        : (serverParts.length > 1 ? serverParts[1] : "")
                    
                    RowLayout {
                        Layout.fillWidth: true
                        Text {
                            text: parent.parent.srvName
                            color: "white"
                            font.pixelSize: 22
                            font.bold: true
                            Layout.fillWidth: true
                            horizontalAlignment: Text.AlignHCenter
                            elide: Text.ElideRight
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        Text {
                            // В режиме щита пинга и скорости туннеля просто нет —
                            // показывать «Ping: нет ответа» здесь бессмысленно и
                            // сбивает с толку. Строка ещё и не помещалась.
                            text: parent.parent.shieldOnly
                                    ? parent.parent.srvSub
                                    : parent.parent.srvSub
                                      + (parent.parent.srvSub !== "" ? " | Ping: " : "Ping: ")
                                      + Backend.pingStr + " | " + Backend.speedStr
                            color: "#8E8E93"
                            font.pixelSize: 13
                            Layout.fillWidth: true
                            Layout.preferredWidth: 0
                            elide: Text.ElideRight
                            horizontalAlignment: Text.AlignHCenter
                        }
                    }
                }
            }
        }

        // SETTINGS TAB
        Item {
            id: settingsTab
            Text {
                id: settingsTitle
                text: "НАСТРОЙКИ"
                color: "white"
                font.pixelSize: 24
                font.bold: true
                anchors.top: parent.top
                anchors.topMargin: 40
                anchors.left: parent.left
                anchors.leftMargin: 25
            }

            ScrollView {
                id: settingsScroll
                anchors.top: settingsTitle.bottom
                anchors.topMargin: 20
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottomMargin: 20
                anchors.leftMargin: 20
                anchors.rightMargin: 20
                clip: true
                // Горизонтальную прокрутку выключаем: содержимое должно
                // помещаться по ширине, а не разъезжаться вбок.
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                ColumnLayout {
                    id: settingsColumn
                    width: settingsScroll.availableWidth
                    spacing: 25

                    // ВЫБОР СЕРВЕРА
                    Text { text: "ВЫБОР СЕРВЕРА"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout {
                        ComboBox {
                            id: serverCombo
                            Layout.fillWidth: true
                            model: Backend.serverList
                            textRole: "display"
                            currentIndex: Backend.selectedServer
                            onActivated: Backend.selectedServer = index
                            background: Rectangle { color: "#131316"; radius: 5; border.color: "#333"; border.width: 1 }
                            contentItem: Text { text: parent.currentText; color: "white"; font.pixelSize: 14; verticalAlignment: Text.AlignVCenter; leftPadding: 10 }

                            delegate: ItemDelegate {
                                width: serverCombo.width
                                text: modelData.display
                                contentItem: Text { text: parent.text; color: "white"; font.pixelSize: 14 }
                                background: Rectangle { color: parent.highlighted ? "#ff2a4b" : "#111115" }
                                highlighted: serverCombo.highlightedIndex === index
                            }
                        }
                    }
                    Button {
                        text: "🚀 НАЙТИ ЛУЧШИЙ СЕРВЕР (авто по пингу)"
                        Layout.fillWidth: true
                        height: 40
                        background: Rectangle { color: "#00ffcc"; radius: 5 }
                        contentItem: Text { text: parent.text; color: "black"; font.bold: true; font.pixelSize: 13; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                        scale: pressed ? 0.96 : 1.0
                        Behavior on scale { NumberAnimation { duration: 100 } }
                        onClicked: { Backend.autoSelectBest(); serverCombo.currentIndex = Backend.selectedServer }
                    }

                    // ПОДПИСКИ
                    Text { text: "МЕНЕДЖЕР ПОДПИСОК И СЕРВЕРОВ"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    
                    ColumnLayout {
                        Layout.fillWidth: true
                        // Разрешаем колонке сжиматься до ширины окна.
                        //
                        // Без этого раскладка берёт минимумом СОБСТВЕННУЮ
                        // «естественную» ширину — сумму полного текста имени
                        // подписки и ссылки «удалить». Замер показывал карточку
                        // в 434 px при колонке 360: содержимое просто вылезало
                        // за правый край, и обрезалось всё подряд.
                        // Layout.fillWidth растягивает, но НЕ сжимает —
                        // сжатие разрешает только явный нулевой минимум.
                        Layout.preferredWidth: 0
                        spacing: 10

                        // Список подписок
                        Repeater {
                            id: subsRepeater
                            model: Backend.getSubscriptions()
                            // Делегат — сразу карточка, без лишней обёртки
                            // RowLayout: каждый промежуточный слой добавлял
                            // собственный минимум и мешал сжатию.
                                Rectangle {
                                    id: subCard
                                    Layout.fillWidth: true
                                    Layout.preferredWidth: 0
                                    height: 40
                                    color: "#131316"
                                    radius: 5
                                    border.color: "#333"
                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.margins: 10
                                        // Layout.minimumWidth: 0 обязателен.
                                        // Без него раскладка считает минимумом
                                        // ПОЛНУЮ ширину текста и не даёт ему
                                        // сжаться — длинное имя подписки
                                        // («✨SiriusVPN ✨ Main -:80649») распирало
                                        // строку и выталкивало кнопку «Удалить»
                                        // за правый край окна. elide при этом
                                        // не срабатывал: сжиматься было не с чего.
                                        Text {
                                            id: subName
                                            text: modelData.name || "Без названия"
                                            color: "white"; font.bold: true
                                            Layout.fillWidth: true
                                            // preferredWidth: 0, а НЕ minimumWidth.
                                            // Qt считает minimumWidth: 0 «не задано»
                                            // и берёт минимумом полную ширину текста —
                                            // строка раздувалась до 418 px при окне 360.
                                            Layout.preferredWidth: 0
                                            elide: Text.ElideRight
                                        }
                                        // Текстовая ссылка, а не кнопка — ровно
                                        // как в Android-версии. У кнопки с
                                        // подменённым contentItem не считалась
                                        // собственная ширина: прямоугольник
                                        // выходил уже надписи, и «Удалить»
                                        // вылезало за край карточки.
                                        Text {
                                            id: subDelete
                                            text: "удалить"
                                            color: "#ff2a4b"
                                            font.pixelSize: 13
                                            Layout.alignment: Qt.AlignVCenter
                                            opacity: delMouse.pressed ? 0.5 : 1.0
                                            MouseArea {
                                                id: delMouse
                                                anchors.fill: parent
                                                anchors.margins: -6      // палец/курсор попадает мимо букв
                                                cursorShape: Qt.PointingHandCursor
                                                onClicked: {
                                                    Backend.removeSubscription(index)
                                                    subsRepeater.model = Backend.getSubscriptions()
                                                }
                                            }
                                        }
                                    }
                                }
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            Layout.preferredWidth: 0
                            TextField {
                                id: subInput
                                placeholderText: "Вставьте URL подписки или сервера (vless://...)"
                                color: "white"
                                background: Rectangle { color: "#131316"; radius: 5; border.color: "#333" }
                                Layout.fillWidth: true
                                // Тот же случай: длинная подсказка задавала полю
                                // естественную ширину и выдавливала кнопку за край.
                                Layout.preferredWidth: 0
                            }
                            Button {
                                text: "Добавить"
                                background: Rectangle { color: "#00ffcc"; radius: 5 }
                                contentItem: Text { text: parent.text; color: "black"; font.bold: true }
                                scale: pressed ? 0.9 : 1.0
                                Behavior on scale { NumberAnimation { duration: 100 } }
                                onClicked: {
                                    var url = subInput.text.trim();
                                    if (url.length > 0) {
                                        var name = "Новая подписка";
                                        var hashIdx = url.lastIndexOf("#");
                                        if (hashIdx !== -1) {
                                            name = decodeURIComponent(url.substring(hashIdx + 1));
                                        } else if (url.indexOf("http") === 0) {
                                            name = "Провайдер подписки";
                                        }
                                        Backend.addSubscription(url, name);
                                        subInput.text = "";
                                        subsRepeater.model = Backend.getSubscriptions();
                                    }
                                }
                            }
                        }
                        
                        Button {
                            text: "ОБНОВИТЬ И ЗАГРУЗИТЬ СЕРВЕРЫ"
                            Layout.fillWidth: true
                            Layout.topMargin: 5
                            height: 45
                            background: Rectangle { color: "#ff2a4b"; radius: 5 }
                            contentItem: Text { text: parent.text; color: "white"; font.bold: true; font.pixelSize: 15; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                            scale: pressed ? 0.95 : 1.0
                            Behavior on scale { NumberAnimation { duration: 100 } }
                            onClicked: Backend.loadServers()
                        }
                    }

                    // AMNEZIAWG 2.0
                    Text { text: "AMNEZIAWG 2.0 (БРОНЕБОЙНЫЙ WG)"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 8

                        Repeater {
                            id: awgRepeater
                            model: Backend.getAwgConfigs()
                            RowLayout {
                                Layout.fillWidth: true
                                Rectangle {
                                    Layout.fillWidth: true
                                    height: 40
                                    color: "#131316"; radius: 5; border.color: "#00ffcc"
                                    RowLayout {
                                        anchors.fill: parent; anchors.margins: 10
                                        Text { text: "🛡️ " + (modelData.name || "AWG"); color: "#00ffcc"; font.bold: true; Layout.fillWidth: true; Layout.minimumWidth: 0; elide: Text.ElideRight }
                                        Button {
                                            text: "Удалить"
                                            background: Rectangle { color: "#ff2a4b"; radius: 3 }
                                            contentItem: Text { text: parent.text; color: "white"; font.pixelSize: 12 }
                                            onClicked: { Backend.removeAwgConfig(index); awgRepeater.model = Backend.getAwgConfigs(); serverCombo.model = Backend.serverList }
                                        }
                                    }
                                }
                            }
                        }

                        TextField {
                            id: awgName
                            placeholderText: "Имя сервера AWG (необязательно)"
                            color: "white"
                            background: Rectangle { color: "#131316"; radius: 5; border.color: "#333" }
                            Layout.fillWidth: true
                        }
                        ScrollView {
                            Layout.fillWidth: true
                            implicitHeight: 120
                            TextArea {
                                id: awgConf
                                placeholderText: "Вставь сюда AmneziaWG .conf ([Interface]/[Peer] + Jc/S1/S2/H1-H4)..."
                                color: "white"
                                background: Rectangle { color: "#131316"; radius: 5; border.color: "#333" }
                                wrapMode: TextEdit.Wrap
                                font.family: "Monospace"
                                font.pixelSize: 11
                            }
                        }
                        Button {
                            text: "➕ ДОБАВИТЬ AMNEZIAWG"
                            Layout.fillWidth: true
                            height: 42
                            background: Rectangle { color: "#00ffcc"; radius: 5 }
                            contentItem: Text { text: parent.text; color: "black"; font.bold: true; font.pixelSize: 14; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                            scale: pressed ? 0.96 : 1.0
                            Behavior on scale { NumberAnimation { duration: 100 } }
                            onClicked: {
                                if (awgConf.text.trim().length > 0) {
                                    Backend.addAwgConfig(awgName.text, awgConf.text)
                                    awgConf.text = ""; awgName.text = ""
                                    awgRepeater.model = Backend.getAwgConfigs()
                                    serverCombo.model = Backend.serverList
                                }
                            }
                        }
                        Text {
                            text: "AWG сам маскирует WireGuard под шум (junk-пакеты) — DPI его не видит, Zapret не нужен. Выбери AWG-сервер в списке выше и жми ПОДКЛЮЧИТЬ."
                            color: "#777"; font.pixelSize: 11; wrapMode: Text.Wrap; Layout.fillWidth: true
                        }
                    }

                    // РЕЖИМ РАБОТЫ
                    //
                    // Реакция стоит на onToggled, а НЕ на onCheckedChanged.
                    // onCheckedChanged срабатывает и когда состояние меняет сама
                    // привязка «checked: Backend.…»: обработчик писал в Backend,
                    // Backend пересчитывал привязку, та снова дёргала обработчик.
                    // Qt ловил это как «Binding loop detected», а выбор режима
                    // просто не запоминался — оба переключателя оставались пустыми.
                    // onToggled приходит только от живого нажатия.
                    Text { text: "РЕЖИМ РАБОТЫ"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }

                    ButtonGroup { id: modeGroup }
                    RowLayout {
                        RadioButton {
                            text: "Только VPN (Sing-box)"
                            checked: Backend.tunEnabled && !Backend.dpiEnabled
                            ButtonGroup.group: modeGroup
                            onToggled: {
                                if (checked) {
                                    Backend.tunEnabled = true
                                    if (!parallelSwitch.checked) Backend.dpiEnabled = false
                                }
                            }
                            contentItem: Text { text: parent.text; color: "white"; leftPadding: parent.indicator.width + parent.spacing; verticalAlignment: Text.AlignVCenter }
                        }
                    }
                    RowLayout {
                        RadioButton {
                            text: "Только обход DPI (Zapret)"
                            checked: !Backend.tunEnabled && Backend.dpiEnabled
                            ButtonGroup.group: modeGroup
                            onToggled: {
                                if (checked) {
                                    Backend.dpiEnabled = true
                                    if (!parallelSwitch.checked) Backend.tunEnabled = false
                                }
                            }
                            contentItem: Text { text: parent.text; color: "white"; leftPadding: parent.indicator.width + parent.spacing; verticalAlignment: Text.AlignVCenter }
                        }
                    }
                    RowLayout {
                        Switch {
                            id: parallelSwitch
                            text: "VPN + Zapret одновременно (режим БОГА)"
                            checked: Backend.tunEnabled && Backend.dpiEnabled
                            onToggled: {
                                if (checked) {
                                    modeGroup.checkState = Qt.Unchecked
                                    Backend.tunEnabled = true
                                    Backend.dpiEnabled = true
                                } else {
                                    Backend.tunEnabled = false
                                    Backend.dpiEnabled = false
                                }
                            }
                            contentItem: Text { text: parent.text; color: "#ff2a4b"; font.bold: true; leftPadding: parent.indicator.width + parent.spacing; verticalAlignment: Text.AlignVCenter; wrapMode: Text.Wrap }
                        }
                    }
                    
                    // СТРАТЕГИЯ ОБХОДА DPI
                    Text { text: "СТРАТЕГИЯ ОБХОДА DPI (ZAPRET)"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 6
                        ComboBox {
                            id: dpiStratCombo
                            Layout.fillWidth: true
                            model: Backend.dpiStrategyList
                            currentIndex: Backend.dpiStrategy
                            onActivated: Backend.dpiStrategy = index
                            background: Rectangle { color: "#131316"; radius: 5; border.color: "#333"; border.width: 1 }
                            contentItem: Text { text: parent.currentText; color: "white"; font.pixelSize: 14; verticalAlignment: Text.AlignVCenter; leftPadding: 10 }
                            delegate: ItemDelegate {
                                width: dpiStratCombo.width
                                contentItem: Text { text: modelData; color: "white"; font.pixelSize: 13 }
                                background: Rectangle { color: highlighted ? "#ff2a4b" : "#111115" }
                                highlighted: dpiStratCombo.highlightedIndex === index
                            }
                        }
                        Text {
                            text: "Щит работает системно (Zapret 2 / nfqws) и прикрывает весь трафик машины, "
                                + "включая браузер. Если сайт не открывается — смените стратегию. "
                                + "«YouTube и Google» — при рывках видео; «Без QUIC» — когда видео режут по UDP; "
                                + "«Тяжёлая» помогает на злых узлах, но на части сетей рвёт соединения."
                            color: "#777"; font.pixelSize: 11; wrapMode: Text.Wrap; Layout.fillWidth: true
                        }
                        Button {
                            text: "🩺 ДИАГНОСТИКА (проверить движки)"
                            Layout.fillWidth: true
                            height: 40
                            background: Rectangle { color: "#131316"; radius: 5; border.color: "#00ffcc"; border.width: 1 }
                            contentItem: Text { text: parent.text; color: "#00ffcc"; font.bold: true; font.pixelSize: 13; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                            scale: pressed ? 0.96 : 1.0
                            Behavior on scale { NumberAnimation { duration: 100 } }
                            onClicked: { Backend.runDiagnostics(); stackLayout.currentIndex = 2 }
                        }
                    }

                    // ЗАЩИТА И РОУТИНГ (KARING-ФИЧИ)
                    Text { text: "ЗАЩИТА И РОУТИНГ (KARING)"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout {
                        Text { text: "Kill-switch (без утечек при обрыве)"; color: "white"; Layout.fillWidth: true }
                        Switch { checked: Backend.killSwitch; onClicked: Backend.killSwitch = checked }
                    }
                    RowLayout {
                        Text { text: "Гео-роутинг (geoip/geosite: RU direct, блок рекламы)"; color: "white"; Layout.fillWidth: true }
                        Switch { checked: Backend.geoRouting; onClicked: Backend.geoRouting = checked }
                    }
                    RowLayout {
                        Text { text: "Авто-реконнект при обрыве (ротация нод)"; color: "white"; Layout.fillWidth: true }
                        Switch { checked: Backend.autoReconnect; onClicked: Backend.autoReconnect = checked }
                    }
                    RowLayout {
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 0
                            Text { text: "Убить другие туннели/прокси при подключении"; color: "white" }
                            Text { text: "Yggdrasil (tun0) и сервер awg0 защищены — связь не оборвётся"; color: "#777"; font.pixelSize: 10 }
                        }
                        Switch { checked: Backend.killOthers; onClicked: Backend.killOthers = checked }
                    }

                    // ОБЩИЕ
                    Text { text: "ОБЩИЕ"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout { Text { text: "Тема оформления"; color: "white"; Layout.fillWidth: true } ComboBox { model: ["Aqua Dark", "Amnesia Clone", "Blood Red"]; background: Rectangle { color: "#131316" } contentItem: Text{ text: parent.currentText; color:"white" } } }
                    RowLayout { Text { text: "Уровень логов"; color: "white"; Layout.fillWidth: true } ComboBox { model: ["INFO", "DEBUG", "TRACE", "FATAL"]; background: Rectangle { color: "#131316" } contentItem: Text{ text: parent.currentText; color:"white" } } }
                    RowLayout { Text { text: "URL-тесты (Интервал)"; color: "white"; Layout.fillWidth: true } ComboBox { model: ["Авто (10 мин)", "1 мин", "Отключено"]; background: Rectangle { color: "#131316" } contentItem: Text{ text: parent.currentText; color:"white" } } }
                    
                    // МАРШРУТИЗАЦИЯ И DNS
                    // МАРШРУТИЗАЦИЯ И DNS
                    Text { text: "МАРШРУТИЗАЦИЯ И DNS"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout { Text { text: "Стек IP (IPv4 / IPv6)"; color: "white"; Layout.fillWidth: true } ComboBox { model: ["Авто (Prefer IPv4)", "Только IPv4", "Только IPv6"]; currentIndex: Backend.ipStrategy; onActivated: Backend.ipStrategy = index; background: Rectangle { color: "#131316" } contentItem: Text{ text: parent.currentText; color:"white" } } }
                    RowLayout { Text { text: "Умный роутинг (Auto RU/IR)"; color: "white"; Layout.fillWidth: true } Switch { checked: true } }
                    RowLayout { Text { text: "Локальный DNS (FakeIP)"; color: "white"; Layout.fillWidth: true } Switch { checked: true } }
                    
                    // ВХОДЯЩИЕ
                    Text { text: "ВХОДЯЩИЕ (INBOUNDS)"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout { Text { text: "Порты (SOCKS/HTTP/Mixed)"; color: "white"; Layout.fillWidth: true } TextField { text: "10808"; color: "white"; background: Rectangle { color: "#131316" } } }

                    // ТРЮКИ TLS И XRAY
                    Text { text: "ТРЮКИ TLS & XRAY CORE"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout { Text { text: "Умный Надсмотрщик (Auto Hysteria2 -> VLESS)"; color: "white"; Layout.fillWidth: true } Switch { checked: Backend.autoOptimize; onClicked: Backend.autoOptimize = checked } }
                    RowLayout { Text { text: "Режим TUN (Весь системный трафик в VPN)"; color: "white"; Layout.fillWidth: true } Switch { checked: Backend.tunMode; onClicked: Backend.tunMode = checked } }
                    RowLayout { Text { text: "Принудительный Протокол"; color: "white"; Layout.fillWidth: true } ComboBox { model: ["Auto (Надсмотрщик)", "Только Hysteria2", "Только VLESS (Reality)", "Только VLESS (gRPC)"]; currentIndex: Backend.protocolMode; onActivated: Backend.protocolMode = index; background: Rectangle { color: "#131316" } contentItem: Text{ text: parent.currentText; color:"white" } } }
                    RowLayout { Text { text: "Автонастройка Xray конфигов"; color: "white"; Layout.fillWidth: true } Switch { checked: true } }

                    // WARP
                    Text { text: "CLOUDFLARE WARP"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout { Text { text: "Включить WARP+"; color: "white"; Layout.fillWidth: true } Switch { checked: false } }
                    RowLayout { Text { text: "WARP Шумы (Noises/Packet Size)"; color: "white"; Layout.fillWidth: true } Switch { checked: true } }
                    RowLayout { Text { text: "Направление WARP"; color: "white"; Layout.fillWidth: true } ComboBox { model: ["Прокси через WARP", "WARP через Прокси", "Авто"]; background: Rectangle { color: "#131316" } contentItem: Text{ text: parent.currentText; color:"white" } } }

                    // РЕЖИМ ЧЕБУРНЕТА
                    Text { text: "RAW КОНФИГ (ОБХОД БЕЛЫХ СПИСКОВ)"; color: "#ff2a4b"; font.pixelSize: 16; font.bold: true }
                    RowLayout { 
                        Text { text: "Использовать RAW JSON конфиг"; color: "white"; Layout.fillWidth: true } 
                        Switch { checked: Backend.useCustomConfig; onClicked: Backend.useCustomConfig = checked } 
                    }
                    ScrollView {
                        Layout.fillWidth: true
                        implicitHeight: 150
                        visible: Backend.useCustomConfig
                        TextArea {
                            id: customConfigArea
                            placeholderText: "Вставь сюда JSON конфиг (VLESS/Reality/CDN)..."
                            color: "white"
                            background: Rectangle { color: "#131316" }
                            wrapMode: TextEdit.Wrap
                            text: Backend.customConfigText
                            onTextChanged: Backend.customConfigText = text
                        }
                    }

                    // Просто отступ снизу.
                    //
                    // Было «Layout.fillHeight: true»: в прокручиваемой колонке
                    // распорка съедала всю оставшуюся высоту, из-за чего
                    // contentHeight считался неверно и список переставал
                    // прокручиваться — нижние разделы (стратегия щита, защита
                    // и роутинг) были попросту недостижимы.
                    Item { Layout.preferredHeight: 40; Layout.fillWidth: true }
                }
            } // End ScrollView
        } // End settingsTab

        // LOGS TAB
        Item {
            id: logsTab
            RowLayout {
                id: logsTitleRow
                anchors.top: parent.top
                anchors.topMargin: 40
                anchors.left: parent.left
                anchors.leftMargin: 25
                anchors.right: parent.right
                anchors.rightMargin: 25

                Text {
                    text: "LOGS"
                    color: "white"
                    font.pixelSize: 24
                    font.bold: true
                    Layout.fillWidth: true
                }
                Switch {
                    id: autoScrollSwitch
                    checked: true
                    text: "Автопрокрутка"
                    contentItem: Text {
                        text: parent.text
                        color: "white"
                        font.pixelSize: 12
                        font.bold: true
                        leftPadding: parent.indicator.width + parent.spacing
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
            
            ScrollView {
                anchors.top: logsTitleRow.bottom
                anchors.topMargin: 20
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottomMargin: 20
                anchors.leftMargin: 20
                anchors.rightMargin: 20
                clip: true

                TextArea {
                    id: logOutput
                    readOnly: true
                    selectByMouse: true
                    color: "#00ffcc"
                    font.pixelSize: 12
                    font.family: "Monospace"
                    background: null
                    text: "--- System Log Initialized ---\n"
                }
            }
        }
    }

        // Bottom Navigation Bar
    Rectangle {
        id: navBar
        width: parent.width
        height: 70
        anchors.bottom: parent.bottom
        color: "#000000"
        border.color: "#1a1a20"
        border.width: 1

        RowLayout {
            anchors.fill: parent
            anchors.margins: 5
            spacing: 0

            ToolButton {
                Layout.fillWidth: true
                Layout.fillHeight: true
                background: Rectangle { color: "transparent" }
                contentItem: ColumnLayout {
                    spacing: 2
                    Text {
                        text: "🏠"
                        font.pixelSize: 24
                        horizontalAlignment: Text.AlignHCenter
                        Layout.alignment: Qt.AlignHCenter
                    }
                    Text {
                        text: "ГЛАВНАЯ"
                        color: stackLayout.currentIndex === 0 ? "#00ffcc" : "#555"
                        font.pixelSize: 10
                        font.bold: true
                        horizontalAlignment: Text.AlignHCenter
                        Layout.alignment: Qt.AlignHCenter
                    }
                }
                onClicked: stackLayout.currentIndex = 0
            }
            ToolButton {
                Layout.fillWidth: true
                Layout.fillHeight: true
                background: Rectangle { color: "transparent" }
                contentItem: ColumnLayout {
                    spacing: 2
                    Text {
                        text: "⚙️"
                        font.pixelSize: 24
                        horizontalAlignment: Text.AlignHCenter
                        Layout.alignment: Qt.AlignHCenter
                    }
                    Text {
                        text: "НАСТРОЙКИ"
                        color: stackLayout.currentIndex === 1 ? "#00ffcc" : "#555"
                        font.pixelSize: 10
                        font.bold: true
                        horizontalAlignment: Text.AlignHCenter
                        Layout.alignment: Qt.AlignHCenter
                    }
                }
                onClicked: stackLayout.currentIndex = 1
            }
            ToolButton {
                Layout.fillWidth: true
                Layout.fillHeight: true
                background: Rectangle { color: "transparent" }
                contentItem: ColumnLayout {
                    spacing: 2
                    Text {
                        text: "📜"
                        font.pixelSize: 24
                        horizontalAlignment: Text.AlignHCenter
                        Layout.alignment: Qt.AlignHCenter
                    }
                    Text {
                        text: "ЛОГИ"
                        color: stackLayout.currentIndex === 2 ? "#ff2a4b" : "#555"
                        font.pixelSize: 10
                        font.bold: true
                        horizontalAlignment: Text.AlignHCenter
                        Layout.alignment: Qt.AlignHCenter
                    }
                }
                onClicked: stackLayout.currentIndex = 2
            }
        }
    }

    Connections {
        target: Backend
        function onLogMsg(msg) {
            if (autoScrollSwitch.checked) {
                logOutput.append(msg)
            } else {
                logOutput.insert(logOutput.length, msg + "\n")
            }
        }
    }
}
